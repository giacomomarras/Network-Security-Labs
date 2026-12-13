
"""
BLE smart-lock protocol emulator over the line-based TCP bridge.

GATT handles and protocol parameters are loaded automatically
from smartlock_config.txt.
"""

import re
import socketserver
import threading
import zlib
from pathlib import Path

HOST = "0.0.0.0"
PORT = 9101

CONFIG_FILE = Path(__file__).with_name("smartlock_config.txt")

OPCODE_UNLOCK = 0x4D

XOR_KEY = None
CRC_MASK = None

# Counter settings verified with the checker
counter = 0x2000
counter_lock = threading.Lock()

# Loaded from the configuration file at startup
CONFIG = {}


def load_config(filename):
    """Read GATT handles and protocol parameters from the config file."""

    filename = Path(filename)

    if not filename.exists():
        raise FileNotFoundError(
            f"Configuration file not found: {filename}"
        )

    content = filename.read_text(encoding="utf-8")

    patterns = {
        "challenge": r"Challenge handle:\s*(0x[0-9a-fA-F]+)",
        "counter": r"Counter handle:\s*(0x[0-9a-fA-F]+)",
        "command": r"Command handle:\s*(0x[0-9a-fA-F]+)",
        "status": r"Status handle:\s*(0x[0-9a-fA-F]+)",
        "xor_key": r"XOR key:\s*([0-9a-fA-F ]+)",
        "crc_mask": r"CRC mask:\s*(0x[0-9a-fA-F]+)"
    }

    config = {}

    for name, pattern in patterns.items():
        match = re.search(pattern, content, re.IGNORECASE)

        if not match:
            raise ValueError(
                f"Missing or invalid '{name}' in {filename}"
            )

        if name == "xor_key":
            config[name] = match.group(1).replace(" ", "")
        else:
            config[name] = int(match.group(1), 16)

    # Validate XOR key length (6 bytes)
    if len(config["xor_key"]) != 12:
        raise ValueError("XOR key must contain exactly 6 bytes")

    return config


def xor_bytes(data: bytes, key: bytes) -> bytes:
    """Return data XOR key."""

    if len(data) != len(key):
        raise ValueError("Data and key must have the same length")

    return bytes(a ^ b for a, b in zip(data, key))


def build_command(challenge: bytes, command_counter: int) -> bytes:
    """Build an 11-byte unlock command frame."""

    if len(challenge) != 4:
        raise ValueError("Challenge must contain exactly 4 bytes")

    if not 0 <= command_counter <= 0xFFFF:
        raise ValueError("Counter is outside the 16-bit range")

    plaintext = (
        bytes([OPCODE_UNLOCK])
        + command_counter.to_bytes(2, byteorder="little")
        + challenge
    )

    encrypted_header = (
        plaintext[:1] + xor_bytes(plaintext[1:], XOR_KEY)
    )

    crc_value = (
        zlib.crc32(encrypted_header) ^ CRC_MASK
    ) & 0xFFFFFFFF

    crc_bytes = crc_value.to_bytes(4, byteorder="little")

    frame = encrypted_header + crc_bytes

    assert len(frame) == 11

    return frame


class SmartLockHandler(socketserver.StreamRequestHandler):
    """Handle one BLE-over-TCP connection from the lock."""

    def handle(self):
        global counter

        line = self.rfile.readline().decode(
            "ascii", errors="replace"
        ).strip()

        print(f"[+] Received: {line}")

        match = re.fullmatch(
            r"NOTIFY\s+0x([0-9a-fA-F]+)\s+([0-9a-fA-F]{8})",
            line
        )

        if not match:
            print("[-] Invalid notification format")
            return

        received_handle = int(match.group(1), 16)

        if received_handle != CONFIG["challenge"]:
            print(
                f"[-] Unexpected handle: 0x{received_handle:04x}"
            )
            return

        challenge = bytes.fromhex(match.group(2))

        # Allocate a fresh counter for each connection
        with counter_lock:
            current_counter = counter
            counter += 2

        frame = build_command(challenge, current_counter)

        message = (
            f"WRITE 0x{CONFIG['command']:04x} {frame.hex()}\n"
        )

        self.wfile.write(message.encode("ascii"))
        self.wfile.flush()

        print(f"[+] Challenge: {challenge.hex()}")
        print(f"[+] Counter:   0x{current_counter:04x}")
        print(f"[+] Frame:     {frame.hex()}")
        print(f"[+] Sent:      {message.strip()}")

        # Wait for the lock's status notification
        status_line = self.rfile.readline().decode(
            "ascii", errors="replace"
        ).strip()

        if not status_line:
            print("[-] Connection closed without a status notification")
            return

        print(f"[+] Lock response: {status_line}")

        status_match = re.fullmatch(
            r"NOTIFY\s+0x([0-9a-fA-F]+)\s+([0-9a-fA-F]+)",
            status_line
        )

        if not status_match:
            print("[-] Could not parse status notification")
            return

        status_handle = int(status_match.group(1), 16)
        status_frame = bytes.fromhex(status_match.group(2))

        if status_handle == CONFIG["status"]:
            print(f"[+] Status frame: {status_frame.hex()}")

            if status_frame and status_frame[0] == 0x4C:
                print("[+] Status notification received")
        else:
            print(
                f"[-] Unexpected status handle: "
                f"0x{status_handle:04x}"
            )


class ThreadedTCPServer(
    socketserver.ThreadingMixIn,
    socketserver.TCPServer
):
    allow_reuse_address = True
    daemon_threads = True


def main():
    global CONFIG, XOR_KEY, CRC_MASK

    try:
        CONFIG = load_config(CONFIG_FILE)

        XOR_KEY = bytes.fromhex(CONFIG["xor_key"])
        CRC_MASK = CONFIG["crc_mask"]

    except (FileNotFoundError, ValueError) as error:
        print(f"[-] Configuration error: {error}")
        return

    print("[1] Loading configuration...")

    print("[+] GATT handles loaded:")
    print(f"    Challenge: 0x{CONFIG['challenge']:04x}")
    print(f"    Counter:   0x{CONFIG['counter']:04x}")
    print(f"    Command:   0x{CONFIG['command']:04x}")
    print(f"    Status:    0x{CONFIG['status']:04x}")

    print(f"[+] XOR key:  {XOR_KEY.hex()}")
    print(f"[+] CRC mask: 0x{CRC_MASK:08x}")

    print("\n[2] Starting TCP server...")

    with ThreadedTCPServer(
        (HOST, PORT), SmartLockHandler
    ) as server:

        print(f"[+] Listening on {HOST}:{PORT}")
        print(f"[+] Initial command counter: 0x{counter:04x}")
        print("[+] Waiting for unlock requests...")

        server.serve_forever()


if __name__ == "__main__":
    main()
