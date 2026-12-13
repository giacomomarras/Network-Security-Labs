from pathlib import Path
import csv
import re

from scapy.utils import PcapReader
from scapy.layers.dot11 import Dot11, Dot11CCMP, Dot11QoS


PCAP_FILE = Path("capture-5.pcap")
PROTECTED_FILE = Path("output/protected.txt")
OUTPUT_DIR = Path("output/extracted_frames")


def read_frame_numbers(filename):
    """Read candidate frame numbers from the previous script output."""
    frame_numbers = set()

    with filename.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            match = re.match(r"^\s*(\d+)", line)
            if match:
                frame_numbers.add(int(match.group(1)))

    return frame_numbers


def get_packet_number(ccmp):
    """Reconstruct the 48-bit CCMP packet number."""
    names = ["PN0", "PN1", "PN2", "PN3", "PN4", "PN5"]

    if not all(name in ccmp.fields for name in names):
        return ""

    values = [int(ccmp.getfieldval(name)) for name in names]

    return sum(value << (8 * index) for index, value in enumerate(values))


def main():
    if not PCAP_FILE.exists():
        raise FileNotFoundError(f"PCAP file not found: {PCAP_FILE}")

    if not PROTECTED_FILE.exists():
        raise FileNotFoundError(
            f"Input file not found: {PROTECTED_FILE}. "
            "Run 01_inspect_pcap.py first."
        )

    frame_numbers = read_frame_numbers(PROTECTED_FILE)

    if not frame_numbers:
        raise RuntimeError("No frame numbers found in protected.txt")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    manifest_path = Path("output") / "frames_manifest.csv"
    errors_path = OUTPUT_DIR / "extraction_errors.txt"

    rows = []
    errors = []
    extracted_count = 0

    with PcapReader(str(PCAP_FILE)) as capture:
        for frame_number, packet in enumerate(capture, start=1):

            if frame_number not in frame_numbers:
                continue

            if not packet.haslayer(Dot11):
                errors.append(
                    f"Frame {frame_number}: Dot11 layer not found"
                )
                continue

            dot11 = packet[Dot11]

            if not packet.haslayer(Dot11CCMP):
                errors.append(
                    f"Frame {frame_number}: CCMP layer not decoded"
                )
                continue

            ccmp = packet[Dot11CCMP]

            ciphertext = ccmp.getfieldval("data")

            if ciphertext is None:
                errors.append(
                    f"Frame {frame_number}: ciphertext not available"
                )
                continue

            ciphertext = bytes(ciphertext)

            # Scapy versions may expose the CCMP MIC differently.
            mic = b""
            if "mic" in ccmp.fields:
                mic_value = ccmp.getfieldval("mic")
                if mic_value is not None:
                    mic = bytes(mic_value)

            prefix = f"frame_{frame_number:06d}"

            # Preserve the original captured frame.
            (OUTPUT_DIR / f"{prefix}_raw.bin").write_bytes(bytes(packet))

            # Save CCMP components separately.
            ccmp_header = bytes(ccmp)[:8]

            (OUTPUT_DIR / f"{prefix}_ccmp_header.bin").write_bytes(
                ccmp_header
            )
            (OUTPUT_DIR / f"{prefix}_ciphertext.bin").write_bytes(
                ciphertext
            )
            (OUTPUT_DIR / f"{prefix}_mic.bin").write_bytes(mic)

            tid = ""
            if packet.haslayer(Dot11QoS):
                tid = int(packet[Dot11QoS].TID)

            rows.append({
                "frame_number": frame_number,
                "transmitter": dot11.addr2 or "",
                "receiver": dot11.addr1 or "",
                "bssid": dot11.addr3 or "",
                "tid": tid,
                "packet_number": get_packet_number(ccmp),
                "key_id": ccmp.getfieldval("key_id"),
                "ciphertext_length": len(ciphertext),
                "mic_length": len(mic),
                "prefix": prefix
            })

            extracted_count += 1

    fieldnames = [
        "frame_number",
        "transmitter",
        "receiver",
        "bssid",
        "tid",
        "packet_number",
        "key_id",
        "ciphertext_length",
        "mic_length",
        "prefix"
    ]

    with manifest_path.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    errors_path.write_text(
        "\n".join(errors) if errors else "No extraction errors.",
        encoding="utf-8"
    )

    print(f"Candidate frames: {len(frame_numbers)}")
    print(f"Successfully extracted: {extracted_count}")
    print(f"Extraction errors: {len(errors)}")
    print(f"Manifest: {manifest_path}")
    print(f"Output directory: {OUTPUT_DIR}")


if __name__ == "__main__":
    main()
