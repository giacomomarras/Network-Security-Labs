from pathlib import Path
import itertools
import re
import shutil
import subprocess
import sys

# =====================================================
# CONFIGURAZIONE GENERALE
# =====================================================

OUTPUT_DIR = Path("output")
DEFAULT_CAPTURE = Path("capture-5.pcap")

DEFAULT_PREFIX = "Acme"
DEFAULT_DIGITS = 6


# =====================================================
# FUNZIONI GENERALI
# =====================================================

def check_dependencies():
    """Verifica che gli strumenti necessari siano installati."""

    for program in ["tshark", "aircrack-ng"]:
        if not shutil.which(program):
            print(f"[ERRORE] {program} non installato.")
            print("Installa con: sudo apt install tshark aircrack-ng")
            sys.exit(1)

    print("[OK] Dipendenze verificate.")


def run_command(command):
    """Esegue un comando e restituisce il risultato."""

    return subprocess.run(
        command,
        capture_output=True,
        text=True
    )


# =====================================================
# 1. INDIVIDUAZIONE DELLE RETI WI-FI
# =====================================================

def discover_networks(capture):
    """Individua automaticamente la rete Acme-WiFi."""

    print("\n[1/5] Analisi delle reti Wi-Fi...")

    target_ssid = "Acme-WiFi"

    command = [
        "tshark",
        "-r", str(capture),
        "-Y", "wlan.fc.type_subtype == 8",
        "-T", "fields",
        "-e", "wlan.ssid",
        "-e", "wlan.bssid"
    ]

    result = run_command(command)

    if result.returncode != 0:
        print("[ERRORE] Impossibile analizzare la cattura.")
        print(result.stderr)
        sys.exit(1)

    networks = set()

    for line in result.stdout.splitlines():
        fields = line.split("\t")

        if len(fields) < 2:
            continue

        ssid = fields[0].strip()
        bssid = fields[1].strip().lower()

        if ssid == target_ssid and bssid:
            networks.add(bssid)

    if len(networks) == 1:
        bssid = networks.pop()
        print(f"[OK] Rete trovata: {target_ssid} | BSSID: {bssid}")
        return target_ssid, bssid

    if not networks:
        print(f"[ERRORE] Rete {target_ssid} non trovata.")
    else:
        print(f"[ERRORE] Trovati più BSSID per {target_ssid}.")

    sys.exit(1)


# =====================================================
# 2. GENERAZIONE DELLA WORDLIST
# =====================================================

def generate_wordlist(prefix, digits):
    """Genera tutte le password compatibili con il pattern."""

    print("\n[2/5] Generazione delle password candidate...")

    wordlist = OUTPUT_DIR / "candidates.txt"

    total = 10 ** digits

    with wordlist.open("w", encoding="ascii") as file:
        for combination in itertools.product(
            "0123456789", repeat=digits
        ):
            candidate = prefix + "".join(combination)
            file.write(candidate + "\n")

    print(f"[OK] Generate {total:,} password candidate.")
    print(f"[OK] Wordlist: {wordlist}")

    return wordlist


# =====================================================
# 3. RECUPERO DELLA PASSWORD WPA2
# =====================================================

def recover_password(capture, bssid, wordlist, prefix, digits):
    """Verifica le password candidate tramite Aircrack-ng."""

    print("\n[3/5] Recupero della password WPA2...")

    keyfile = OUTPUT_DIR / "recovered_key.txt"

    # Evita di riutilizzare un risultato precedente.
    keyfile.unlink(missing_ok=True)

    command = [
        "aircrack-ng",
        "-a", "2",
        "-b", bssid,
        "-w", str(wordlist),
        "-l", str(keyfile),
        str(capture)
    ]

    print("[INFO] Avvio Aircrack-ng...")
    print("[INFO] Attendere il completamento.\n")

    result = subprocess.run(command)

    if result.returncode != 0 or not keyfile.exists():
        print("[ERRORE] Password non recuperata.")
        sys.exit(1)

    password = keyfile.read_text(
        encoding="utf-8"
    ).strip()

    pattern = re.escape(prefix) + rf"\d{{{digits}}}"

    if not re.fullmatch(pattern, password):
        print("[ERRORE] Formato della password inatteso.")
        sys.exit(1)

    print("\n[OK] Password recuperata:", password)

    return password


# =====================================================
# 4. DECIFRATURA E INDIVIDUAZIONE DEI FLUSSI TCP
# =====================================================

def run_decrypted_tshark(capture, password, ssid, arguments):
    """Esegue TShark applicando la chiave WPA-Personal."""

    key_option = (
        f'uat:80211_keys:"wpa-pwd","{password}:{ssid}"'
    )

    command = [
        "tshark",
        "-r", str(capture),
        "-o", "wlan.enable_decryption:TRUE",
        "-o", key_option
    ] + arguments

    return run_command(command)


def find_tcp_streams(capture, password, ssid):
    """Individua tutti i flussi TCP decifrati."""

    print("\n[4/5] Decifratura e individuazione dei flussi TCP...")

    result = run_decrypted_tshark(
        capture,
        password,
        ssid,
        [
            "-Y", "tcp",
            "-T", "fields",
            "-e", "tcp.stream"
        ]
    )

    if result.returncode != 0:
        print("[ERRORE] Problema durante la decifratura.")
        print(result.stderr)
        sys.exit(1)

    streams = sorted({
        int(line.strip())
        for line in result.stdout.splitlines()
        if line.strip().isdigit()
    })

    print(f"[OK] Flussi TCP individuati: {len(streams)}")

    return streams


# =====================================================
# 5. RICOSTRUZIONE TCP E RICERCA DELLA FLAG
# =====================================================

def find_flag(capture, password, ssid, streams):
    """Ricostruisce i flussi TCP e cerca la flag."""

    print("\n[5/5] Ricostruzione dei flussi e ricerca della flag...")

    stream_file = OUTPUT_DIR / "tcp_streams.txt"

    with stream_file.open(
        "w",
        encoding="utf-8",
        errors="replace"
    ) as file:

        for stream in streams:

            print(f"[INFO] Analisi flusso TCP {stream}...")

            result = run_decrypted_tshark(
                capture,
                password,
                ssid,
                [
                    "-q",
                    "-z", f"follow,tcp,ascii,{stream}"
                ]
            )

            if result.returncode != 0:
                print(f"[ATTENZIONE] Errore nel flusso {stream}.")
                continue

            file.write(
                f"\n========== TCP STREAM {stream} ==========\n"
            )

            file.write(result.stdout)
            file.write("\n")

    # Ricerca della flag nei flussi ricostruiti.
    content = stream_file.read_text(
        encoding="utf-8",
        errors="replace"
    )

    flags = sorted(set(
        re.findall(
            r"netsec\{[^}\r\n]+\}",
            content,
            re.IGNORECASE
        )
    ))

    if flags:
        print("\n" + "=" * 55)
        print("[SUCCESSO] FLAG TROVATA!")
        print("=" * 55)

        for flag in flags:
            print(flag)

        print("=" * 55)

    else:
        print("\n[INFO] Nessuna flag trovata.")
        print(f"[INFO] Controlla manualmente: {stream_file}")

    print(f"\n[OK] Flussi salvati in: {stream_file}")


# =====================================================
# MAIN
# =====================================================

def main():

    print("=" * 55)
    print("       NETSEC LAB - WPA2 AND TCP ANALYSIS")
    print("=" * 55)

    capture = (
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else DEFAULT_CAPTURE
    )

    if not capture.exists():
        print(f"[ERRORE] Cattura non trovata: {capture}")
        sys.exit(1)

    OUTPUT_DIR.mkdir(exist_ok=True)

    check_dependencies()

    # Parametri del pattern richiesto dal laboratorio.
    prefix = DEFAULT_PREFIX
    digits = DEFAULT_DIGITS

    # Identificazione automatica della rete.
    ssid, bssid = discover_networks(capture)

    print(f"\n[INFO] Rete selezionata: {ssid}")
    print(f"[INFO] BSSID individuato: {bssid}")

    # Generazione delle candidate.
    wordlist = generate_wordlist(prefix, digits)

    # Recupero della password.
    password = recover_password(
        capture,
        bssid,
        wordlist,
        prefix,
        digits
    )

    # Decifratura e analisi TCP.
    streams = find_tcp_streams(
        capture,
        password,
        ssid
    )

    if not streams:
        print("[ERRORE] Nessun flusso TCP decifrato.")
        sys.exit(1)

    # Ricerca della flag.
    find_flag(
        capture,
        password,
        ssid,
        streams
    )

    print("\n[+] Laboratorio completato.")


if __name__ == "__main__":
    main()
