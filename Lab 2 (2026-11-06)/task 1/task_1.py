import subprocess
import re
from collections import defaultdict

pcap = "capture-5.pcap"

# Extract TCP information using TShark
fields = [
    "frame.time_epoch",
    "tcp.stream",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "tcp.options.timestamp.tsval",
    "tcp.payload"
]

cmd = ["tshark", "-r", pcap, "-Y", "tcp", "-T", "fields",
       "-E", "separator=\t"]

for field in fields:
    cmd += ["-e", field]

output = subprocess.check_output(cmd, text=True)

# Group packets by TCP stream
streams = defaultdict(list)

for line in output.splitlines():
    values = line.split("\t")
    if len(values) < 6:
        continue

    time, stream, syn, ack, tsval, payload = values

    if not stream or not time:
        continue

    streams[stream].append({
        "time": float(time),
        "syn": syn,
        "ack": ack,
        "tsval": int(tsval) if tsval else None,
        "payload": payload
    })


# Find the admin login connection
admin_stream = None

for stream, packets in streams.items():
    for packet in packets:
        try:
            data = bytes.fromhex(
                packet["payload"].replace(":", "")
            ).decode("latin1")
        except ValueError:
            data = ""

        if "POST /admin/login" in data:
            admin_stream = stream
            break

    if admin_stream is not None:
        break

print("Admin stream:", admin_stream)


# Get the initial SYN timestamp of each connection
def get_syn(packets):
    for p in sorted(packets, key=lambda x: x["time"]):

        syn = str(p["syn"]).lower() in ("1", "true")
        ack = str(p["ack"]).lower() in ("1", "true")

        if syn and not ack and p["tsval"] is not None:
            return p

    return None

anchor = get_syn(streams[admin_stream])

if anchor is None:
    print("ERROR: Initial SYN not found!")

    for p in streams[admin_stream]:
        print(p)

    exit()

t0 = anchor["time"]
v0 = anchor["tsval"]

print("Anchor found!")
print("Time:", t0)
print("TSval:", v0)

print("Admin stream:", admin_stream)
print("Packets in admin stream:", len(streams[admin_stream]))

for p in streams[admin_stream]:
    print(
        "SYN:", p["syn"],
        "ACK:", p["ack"],
        "TSval:", p["tsval"],
        "Time:", p["time"]
    )

samples = {}

for stream, packets in streams.items():
    syn = get_syn(packets)

    if syn:
        samples[stream] = (syn["time"], syn["tsval"])


# Find the clock frequency of the admin PC
best_rate = None
best_score = 0

for rate in range(100, 2001):
    score = sum(
        abs(v - (v0 + rate * (t - t0))) < 100
        for t, v in samples.values()
    )

    if score > best_score:
        best_score = score
        best_rate = rate

print("Estimated clock rate:", best_rate)


# Identify connections belonging to the admin PC
admin_connections = []

for stream, (t, v) in samples.items():
    predicted = v0 + best_rate * (t - t0)

    if abs(v - predicted) < 100:
        admin_connections.append(stream)

print("Admin connections:", admin_connections)


# Extract X-Trace fragments
pieces = {}

for stream in admin_connections:
    for packet in streams[stream]:
        try:
            data = bytes.fromhex(
                packet["payload"].replace(":", "")
            ).decode("latin1")
        except ValueError:
            continue

        matches = re.findall(
            r"X-Trace:\s*([1-8])-([0-9a-f]{6})",
            data,
            re.IGNORECASE
        )

        for number, fragment in matches:
            pieces[int(number)] = fragment


# Reconstruct the flag
token = "".join(pieces[i] for i in range(1, 9))

print("FLAG: netsec{" + token + "}")