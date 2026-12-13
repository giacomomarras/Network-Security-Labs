
import subprocess
import zlib
from pathlib import Path
from collections import Counter

PCAP = "capture-5.pcap"
OUTPUT = "smartlock_config.txt"


def main():

    # Extract ATT packets using TShark
    command = [
        "tshark", "-r", PCAP,
        "-Y", "btatt",
        "-T", "fields",
        "-E", "separator=/t",
        "-e", "frame.number",
        "-e", "btatt.opcode",
        "-e", "btatt.handle",
        "-e", "btatt.value"
    ]

    result = subprocess.run(
        command, capture_output=True, text=True, check=True
    )

    packets = []

    for line in result.stdout.splitlines():
        fields = line.split("\t")

        if len(fields) < 4:
            continue

        _, opcode, handle, value = fields
        packets.append((
            opcode.lower(),
            handle.lower(),
            value.replace(":", "").replace(" ", "").lower()
        ))

    # Identify GATT handles
    handles = {
        "Challenge handle": set(),
        "Counter handle": set(),
        "Command handle": set(),
        "Status handle": set()
    }

    for opcode, handle, value in packets:

        if opcode == "0x1b" and len(value) == 8:
            handles["Challenge handle"].add(handle)

        elif opcode == "0x0b" and len(value) == 4:
            handles["Counter handle"].add(handle)

        elif opcode == "0x12" and len(value) == 22:
            handles["Command handle"].add(handle)

        elif opcode == "0x1b" and len(value) == 22:
            handles["Status handle"].add(handle)

    # Check that each handle has been identified uniquely
    if any(len(values) != 1 for values in handles.values()):
        raise ValueError("Missing or ambiguous GATT handles")

    challenge_h = next(iter(handles["Challenge handle"]))
    counter_h = next(iter(handles["Counter handle"]))
    command_h = next(iter(handles["Command handle"]))
    status_h = next(iter(handles["Status handle"]))

    # Recover XOR key and CRC mask
    counter_bytes = None
    challenge = None
    xor_keys = []
    crc_masks = set()

    for opcode, handle, value in packets:

        if opcode == "0x0b" and handle == counter_h:
            counter_bytes = bytes.fromhex(value)

        elif opcode == "0x1b" and handle == challenge_h:
            challenge = bytes.fromhex(value)

        elif opcode == "0x12" and handle == command_h:
            if counter_bytes is None or challenge is None:
                continue

            frame = bytes.fromhex(value)

            if len(frame) != 11:
                continue

            # Plaintext: counter + challenge
            plaintext = counter_bytes + challenge

            # Encrypted bytes: command frame bytes 1-6
            encrypted = frame[1:7]

            # XOR key = plaintext XOR encrypted
            xor_key = bytes(
                a ^ b for a, b in zip(plaintext, encrypted)
            )

            xor_keys.append(xor_key)

            # CRC mask = calculated CRC XOR captured CRC
            captured_crc = int.from_bytes(frame[7:11], "little")
            calculated_crc = zlib.crc32(frame[:7])

            crc_mask = calculated_crc ^ captured_crc
            crc_masks.add(crc_mask)

            # Reset values for the next exchange
            counter_bytes = None
            challenge = None

    # Verify consistency across captured frames
    if not xor_keys or len(crc_masks) != 1:
        raise ValueError("Could not recover protocol parameters")

    # Recover the most frequent value for each XOR key byte
    xor_key = bytes(
        Counter(key[i] for key in xor_keys).most_common(1)[0][0]
        for i in range(6)
    )

    crc_mask = next(iter(crc_masks))

    # Generate configuration report
    lines = [f"Recovered from {PCAP}:"]

    for name, values in handles.items():
        lines.append(
            f"  {name + ':':20} {next(iter(values))}"
        )

    lines.append(f"  {'XOR key:':20} {xor_key.hex(' ')}")
    lines.append(f"  {'CRC mask:':20} 0x{crc_mask:08X}")

    report = "\n".join(lines)

    print(report)

    Path(OUTPUT).write_text(
        report + "\n", encoding="utf-8"
    )

    print(f"\n[+] Configuration saved to {OUTPUT}")


if __name__ == "__main__":
    main()
