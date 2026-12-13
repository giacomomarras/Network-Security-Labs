import re
import uuid
from collections import Counter, defaultdict

from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import BTLE
from scapy.layers.bluetooth import ATT_Hdr


# -------------------- CONFIGURATION --------------------

PCAP_FILE = "capture-5.pcap"

TARGET_UUID = "6e400001-b5a3-f393-e0a9-e50e24dc4179"
TARGET_SENSOR = b"MeetingRoom"

ADV_ACCESS_ADDRESS = 0x8E89BED6
NOTIFICATION_OPCODE = 0x1B

# Fallback values obtained during the previous analysis.
KNOWN_HANDLES = {
    0x94C92229: 0x003B,
    0xC079C820: 0x001A,
}


# -------------------- STEP 1 --------------------

def load_capture(filename):
    """Load packets from the PCAP file."""
    print("\n[STEP 1] Loading BLE capture...")

    packets = rdpcap(filename)

    print(f"[+] Loaded {len(packets)} packets")

    advertising = sum(
        1 for p in packets
        if p.haslayer(BTLE)
        and int(p[BTLE].access_addr) == ADV_ACCESS_ADDRESS
    )

    print(f"[+] Advertising packets: {advertising}")

    return packets


# -------------------- STEP 2 --------------------

def identify_connections(packets):
    """Identify BLE connections using their Access Addresses."""
    print("\n[STEP 2] Identifying BLE connections...")

    connections = Counter()

    for packet in packets:
        if not packet.haslayer(BTLE):
            continue

        access_address = int(packet[BTLE].access_addr)

        if access_address != ADV_ACCESS_ADDRESS:
            connections[access_address] += 1

    for address, count in connections.items():
        print(f"[+] 0x{address:08X}: {count} packets")

    return connections


# -------------------- STEP 3 --------------------

def find_gatt_characteristics(packets):
    """Find the characteristic value handle using its UUID."""
    print("\n[STEP 3] Searching for the GATT characteristic...")

    uuid_le = uuid.UUID(TARGET_UUID).bytes_le
    uuid_be = uuid.UUID(TARGET_UUID).bytes

    handles = {}

    for packet in packets:
        if not packet.haslayer(BTLE) or not packet.haslayer(ATT_Hdr):
            continue

        access_address = int(packet[BTLE].access_addr)

        if access_address == ADV_ACCESS_ADDRESS:
            continue

        att = packet[ATT_Hdr]
        payload = bytes(att.payload)

        # Search for the characteristic UUID in the ATT payload.
        for target_uuid in (uuid_le, uuid_be):
            index = payload.find(target_uuid)

            if index >= 3:
                properties = payload[index - 3]
                value_handle = int.from_bytes(
                    payload[index - 2:index], "little"
                )

                handles[access_address] = value_handle

                print(
                    f"[+] Connection 0x{access_address:08X}: "
                    f"handle=0x{value_handle:04X}, "
                    f"properties=0x{properties:02X}"
                )
                break

    # Use previously verified handles if automatic detection fails.
    for address, handle in KNOWN_HANDLES.items():
        if address not in handles:
            handles[address] = handle
            print(
                f"[!] Using known handle for "
                f"0x{address:08X}: 0x{handle:04X}"
            )

    return handles


# -------------------- STEP 4 --------------------

def extract_notifications(packets, handles):
    """Extract, deduplicate and reorder notification fragments."""
    print("\n[STEP 4] Extracting GATT notifications...")

    fragments = defaultdict(dict)
    duplicates = Counter()

    for packet in packets:
        if not packet.haslayer(BTLE) or not packet.haslayer(ATT_Hdr):
            continue

        access_address = int(packet[BTLE].access_addr)

        if access_address not in handles:
            continue

        att = packet[ATT_Hdr]

        if int(att.opcode) != NOTIFICATION_OPCODE:
            continue

        payload = bytes(att.payload)

        if len(payload) < 4:
            continue

        # Extract the characteristic handle.
        handle = int.from_bytes(payload[:2], "little")

        if handle != handles[access_address]:
            continue

        # First two bytes are the sequence number.
        sequence = int.from_bytes(payload[2:4], "little")

        # Remaining bytes contain the message fragment.
        fragment = payload[4:]

        if sequence in fragments[access_address]:
            if fragments[access_address][sequence] == fragment:
                duplicates[access_address] += 1
            else:
                print(
                    f"[!] Conflicting duplicate: "
                    f"connection 0x{access_address:08X}, "
                    f"sequence {sequence}"
                )
            continue

        fragments[access_address][sequence] = fragment

    for address, data in fragments.items():
        print(
            f"[+] 0x{address:08X}: "
            f"{len(data)} unique fragments, "
            f"{duplicates[address]} duplicates"
        )

    return fragments


# -------------------- STEP 5 --------------------

def reconstruct_log(fragments):
    """Reconstruct the sensor log in sequence order."""
    print("\n[STEP 5] Reconstructing sensor logs...")

    reconstructed = {}

    for address, data in fragments.items():

        # Sort fragments by their sequence numbers.
        ordered = b"".join(
            data[sequence]
            for sequence in sorted(data)
        )

        reconstructed[address] = ordered

        print(
            f"[+] Connection 0x{address:08X}: "
            f"{len(ordered)} bytes reconstructed"
        )

    return reconstructed


# -------------------- STEP 6 --------------------

def find_target_and_flag(logs):
    """Identify ENV-MeetingRoom and search for the flag."""
    print("\n[STEP 6] Searching for ENV-MeetingRoom...")

    target_log = None
    target_address = None

    for address, content in logs.items():
        if TARGET_SENSOR in content:
            target_log = content
            target_address = address
            break

    if target_log is None:
        print("[-] ENV-MeetingRoom was not found.")
        return

    print(f"[+] Target connection: 0x{target_address:08X}")

    # Decode the reconstructed bytes.
    text = target_log.decode("utf-8", errors="replace")

    # Save the reconstructed log.
    with open("reconstructed_meetingroom.log", "w",
              encoding="utf-8") as file:
        file.write(text)

    print("[+] Log saved to reconstructed_meetingroom.log")

    print("\n========== RECONSTRUCTED LOG ==========")
    print(text)
    print("=======================================")

    # Search for the flag.
    flags = re.findall(r"netsec\{[^}]+\}", text, re.IGNORECASE)

    if flags:
        print("\n[+] FLAG FOUND:")
        for flag in flags:
            print(flag)
    else:
        print("\n[-] No flag found.")


# -------------------- MAIN --------------------

def main():
    packets = load_capture(PCAP_FILE)

    connections = identify_connections(packets)

    handles = find_gatt_characteristics(packets)

    fragments = extract_notifications(packets, handles)

    logs = reconstruct_log(fragments)

    find_target_and_flag(logs)

    print("\n[+] Analysis completed!")


if __name__ == "__main__":
    main()
