import subprocess
import csv
import io
import re
import sys


# Configuration
PCAP_FILE = sys.argv[1] if len(sys.argv) > 1 else "capture-5.pcap"
KNOWN_C2 = "syncbridge.example"
EXPECTED_CONNECTIONS = 8

# Fields extracted from TLS ClientHello packets
FIELDS = [
    "frame.number",
    "tcp.stream",
    "ip.src",
    "ip.dst",
    "tls.handshake.extensions_server_name",
    "tls.handshake.ja4",
    "tls.handshake.ja4_r"
]


def extract_tls_data(pcap_file):
    """Extract TLS ClientHello metadata using TShark."""

    command = [
        "tshark",
        "-r", pcap_file,
        "-Y", "tls.handshake.type == 1",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=\t",
        "-E", "quote=d"
    ]

    for field in FIELDS:
        command.extend(["-e", field])

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    reader = csv.DictReader(
        io.StringIO(result.stdout),
        delimiter="\t"
    )

    return list(reader)


def normalize(value):
    """Return a normalized JA4 fingerprint."""
    return value.strip().lower() if value else ""


def main():

    print("[+] Extracting TLS ClientHello packets...")

    packets = extract_tls_data(PCAP_FILE)

    print(f"[+] ClientHello packets found: {len(packets)}")

    # Identify the known C2 connection
    c2_packets = [
        packet for packet in packets
        if KNOWN_C2 in (
            packet.get("tls.handshake.extensions_server_name") or ""
        ).lower()
    ]

    if not c2_packets:
        print("[-] Known C2 domain not found.")
        return

    # The C2 connection provides the malware fingerprint
    reference = c2_packets[0]
    reference_ja4 = normalize(
        reference.get("tls.handshake.ja4")
    )

    if not reference_ja4:
        print("[-] JA4 unavailable. Check your TShark version.")
        return

    print("\n[+] Known C2 connection:")
    print("    Source:", reference.get("ip.src"))
    print("    Destination:", reference.get("ip.dst"))
    print("    TCP stream:", reference.get("tcp.stream"))
    print("    JA4:", reference_ja4)
    print("    JA4 raw:", reference.get("tls.handshake.ja4_r"))

    # Find connections using the same JA4 fingerprint
    malware_packets = [
        packet for packet in packets
        if normalize(packet.get("tls.handshake.ja4"))
        == reference_ja4
    ]

    # Sort connections by capture order
    malware_packets.sort(
        key=lambda packet: int(packet["frame.number"])
    )

    print("\n[+] Matching connections:")

    token_parts = []

    for packet in malware_packets:

        sni = packet.get(
            "tls.handshake.extensions_server_name"
        ) or ""

        first_label = sni.split(".")[0]

        print(
            f"Frame {packet['frame.number']} | "
            f"Stream {packet['tcp.stream']} | "
            f"{packet.get('ip.src')} -> "
            f"{packet.get('ip.dst')} | "
            f"SNI: {sni}"
        )

        # Extract the six-character hexadecimal label
        if not re.fullmatch(r"[0-9a-fA-F]{6}", first_label):
            print(f"[!] Unexpected SNI label: {first_label}")
            continue

        token_parts.append(first_label.lower())

    # Validate the result
    if len(token_parts) != EXPECTED_CONNECTIONS:
        print(
            f"\n[-] Expected {EXPECTED_CONNECTIONS} connections, "
            f"found {len(token_parts)} valid SNI labels."
        )
        print("    Further fingerprint analysis is required.")
        return

    token = "".join(token_parts)

    print("\n[+] Final flag:")
    print(f"netsec{{{token}}}")


if __name__ == "__main__":
    main()
