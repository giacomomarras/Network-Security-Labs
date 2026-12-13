import subprocess
import sys
import os

# ==============================
# Configuration
# ==============================

PCAP = sys.argv[1] if len(sys.argv) > 1 else "capture-5.pcap"

OUTPUT_DIR = "output"

os.makedirs(OUTPUT_DIR, exist_ok=True)

FIELDS = [
    "frame.number",
    "frame.time",
    "frame.len",
    "wlan.ta",
    "wlan.fc.protected",
    "wlan.fc.retry",
    "wlan.ccmp.extiv",
    "eapol",
    "eapol.keydes.replay_counter"
]

# ==============================
# Helper function
# ==============================

def run_tshark(command, output_file):

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        print(f"[ERROR] TShark failed: {output_file}")
        print(result.stderr)
        sys.exit(1)

    with open(output_file, "w") as file:
        file.write(result.stdout)

    print(f"[OK] Generated: {output_file}")


# ==============================
# 1. Full PCAP inspection
# ==============================

command = [
    "tshark",
    "-r", PCAP,
    "-T", "fields",
    "-E", "header=y",
    "-E", "separator=,",
    "-E", "quote=d"
]

for field in FIELDS:
    command.extend(["-e", field])


# ==============================
# 2. Extract EAPOL frames
# ==============================

eapol_command = [
    "tshark",
    "-r", PCAP,
    "-Y", "eapol",
    "-T", "fields",
    "-E", "header=y",
    "-E", "separator=,",
    "-e", "frame.number",
    "-e", "wlan.sa",
    "-e", "wlan.da",
    "-e", "eapol.keydes.replay_counter",
    "-e", "wlan_rsna_eapol.keydes.msgnr",
    "-e", "wlan_rsna_eapol.keydes.key_info",
    "-e", "wlan_rsna_eapol.keydes.key_info.install",
    "-e", "wlan_rsna_eapol.keydes.key_info.key_ack",
    "-e", "wlan_rsna_eapol.keydes.key_info.key_mic",
    "-e", "wlan_rsna_eapol.keydes.key_info.secure"
]

run_tshark(
    eapol_command,
    os.path.join(OUTPUT_DIR, "eapol.txt")
)



# ==============================
# 3. Extract protected frames
# ==============================

protected_command = [
    "tshark",
    "-r", PCAP,
    "-Y", "wlan.fc.protected == 1 && wlan.fc.type == 2",
    "-T", "fields",
    "-E", "header=y",
    "-E", "separator=,",
    "-e", "frame.number",
    "-e", "wlan.ta",
    "-e", "wlan.ccmp.extiv",
    "-e", "wlan.fc.retry"
]

run_tshark(
    protected_command,
    os.path.join(OUTPUT_DIR, "protected.txt")
)


# ==============================
# Summary
# ==============================

print("\n=== PCAP Analysis Completed ===")
print(f"Input: {PCAP}")
print(f"Output directory: {OUTPUT_DIR}")
print("Generated files:")
print("- eapol.txt")
print("- protected.txt")
