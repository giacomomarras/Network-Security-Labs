from pathlib import Path
from collections import defaultdict
import csv

MANIFEST_FILE = Path("output/frames_manifest.csv")
FRAMES_DIR = Path("output/extracted_frames")
KNOWN_FILE = Path("expense-form.txt")
OUTPUT_DIR = Path("output")

# Expected encrypted frame layout:
# 8 bytes CCMP header (already removed by script 02)
# 8 bytes LLC/SNAP
# 20 bytes IPv4
# 20 bytes TCP
# 8 bytes CCMP MIC
HEADER_LENGTH = 48
MIC_LENGTH = 8


def xor_bytes(first, second):
    length = min(len(first), len(second))
    return bytes(a ^ b for a, b in zip(first[:length], second[:length]))


def load_groups():
    groups = defaultdict(list)

    with MANIFEST_FILE.open(
        "r", newline="", encoding="utf-8"
    ) as file:
        reader = csv.DictReader(file)

        for row in reader:
            tid = row["tid"].strip()

            # Non-QoS frames use priority 0.
            if tid == "":
                tid = "0"

            key = (
                row["transmitter"].strip(),
                tid,
                row["packet_number"].strip(),
                row["key_id"].strip()
            )

            groups[key].append(row)

    return groups


def read_ciphertext(prefix):
    path = FRAMES_DIR / f"{prefix}_ciphertext.bin"

    if not path.exists():
        raise FileNotFoundError(f"Missing file: {path}")

    return path.read_bytes()


def main():
    for path in (MANIFEST_FILE, KNOWN_FILE):
        if not path.exists():
            raise FileNotFoundError(f"Missing input: {path}")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    known_plaintext = KNOWN_FILE.read_bytes()
    groups = load_groups()

    print(f"Known plaintext length: {len(known_plaintext)} bytes")

    source_count = 0
    candidate_count = 0

    report = []

    for nonce_key, frames in groups.items():
        if len(frames) < 2:
            continue

        transmitter, tid, packet_number, key_id = nonce_key

        # Find a frame whose encrypted data length matches:
        # headers + known plaintext + MIC.
        expected_length = (
            HEADER_LENGTH + len(known_plaintext) + MIC_LENGTH
        )

        sources = []

        for frame in frames:
            data = read_ciphertext(frame["prefix"])

            if len(data) == expected_length:
                sources.append((frame, data))

        if not sources:
            continue

        for source_frame, source_data in sources:
            source_count += 1

            # Derive the keystream using the known plaintext.
            encrypted_form = source_data[
                HEADER_LENGTH:HEADER_LENGTH + len(known_plaintext)
            ]

            keystream = xor_bytes(encrypted_form, known_plaintext)

            report.append(
                f"Known plaintext source: frame "
                f"{source_frame['frame_number']}"
            )

            report.append(
                f"Transmitter: {transmitter}, "
                f"TID: {tid}, PN: {packet_number}, Key ID: {key_id}"
            )

            for target_frame in frames:
                if target_frame["prefix"] == source_frame["prefix"]:
                    continue

                target_data = read_ciphertext(target_frame["prefix"])

                if len(target_data) <= HEADER_LENGTH + MIC_LENGTH:
                    continue

                # Decrypt the candidate application payload.
                encrypted_payload = target_data[
                    HEADER_LENGTH:-MIC_LENGTH
                ]

                decrypted = xor_bytes(
                    encrypted_payload,
                    keystream
                )

                output_name = (
                    f"decrypted_frame_"
                    f"{target_frame['frame_number']}.bin"
                )

                output_path = OUTPUT_DIR / output_name
                output_path.write_bytes(decrypted)

                candidate_count += 1

                preview = decrypted[:300].decode(
                    "utf-8", errors="replace"
                )

                report.extend([
                    f"Candidate frame: {target_frame['frame_number']}",
                    f"Encrypted data length: {len(target_data)}",
                    f"Candidate plaintext length: {len(decrypted)}",
                    f"Saved to: {output_path}",
                    "Preview:",
                    preview,
                    "-" * 60
                ])

    report_path = OUTPUT_DIR / "final_results.txt"
    report_path.write_text(
        "\n".join(report) if report else
        "No matching known-plaintext source was found.",
        encoding="utf-8"
    )

    print(f"Known plaintext sources found: {source_count}")
    print(f"Decryption candidates generated: {candidate_count}")
    print(f"Report: {report_path}")

    print("\n========== Final results + flag ==========\n")
    print(report_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
