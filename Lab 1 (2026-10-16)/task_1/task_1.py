import socket
from threading import Thread

# 1. Server configuration
def socket_initialize():
    # Aa TCP server that listens on port 9001
    host_ip = "0.0.0.0" 
    port = 9001

    # Create a TCP socket & make it resusamble after restarting
    server = socket.socket(
        socket.AF_INET, 
        socket.SOCK_STREAM
        )

    server.setsockopt(
        socket.SOL_SOCKET, 
        socket.SO_REUSEADDR, 
        1)

    # Bind the socket to the IP and port
    server.bind((host_ip, port))

    # Start listening for incoming connections
    server.listen()
    print(f"Server listening on port {port}")

    return server

# 2. Client connection handler
# Input: Receive the client data
# Output: Answer by the server
def connection_handler(client_socket, store):
    # Buffer used to accumulate incoming bytes
    buffer = b""

    try:
        # Keep receiving data until the client disconnects.
        while True:

            # Read up to 1024 bytes from the client.
            data_received = client_socket.recv(1024)

            if not data_received:
                break

            # Pass the received bytes to the buffer processor
            buffer = process_buffer(
                data_received,
                buffer,
                client_socket,
                store
            )

    except (ConnectionError, OSError) as error:
        print(f"Client connection error: {error}")

    finally:
        client_socket.close()

# 2.2 Key-Value storage handling
class KeyValueStore:
    def __init__(self):
        self.data = {}

    def set(self, key, value):
        self.data[key] = value
        return "OK"

    def get(self, key):
        if key not in self.data:
            return "NOT_FOUND"

        return self.data[key]

# 3. Command handler
# Command structure: single line terminated with \n
def command_handler(line, store):
    # PING
    if line == "PING":
        return "PONG"

    # ECHO
    if line.startswith("ECHO "):
        return line[5:]

    # Key-value store
    # Parse the command into at most three parts.
    parts = line.split(maxsplit=2)

    if not parts:
        return "ERR"

    command = parts[0]

    # SET <key> <value>
    if command == "SET":
        if len(parts) != 3:
            return "ERR"

        key = parts[1]
        value = parts[2]

        return store.set(key, value)

    # GET <key>
    if command == "GET":
        if len(parts) != 2:
            return "ERR"

        key = parts[1]

        return store.get(key)

    # Unknown command
    return "ERR"

#4. Process buffer
def process_buffer(data_received, buffer, client_socket, store):
    # Append newly received data to the buffer.
    buffer += data_received

    # Process all complete commands.
    while b"\n" in buffer:
        # Extract the next command.
        raw_line, buffer = buffer.split(b"\n", 1)
        raw_line = raw_line.rstrip(b"\r")

        # Decode and execute the command.
        line = raw_line.decode("utf-8")
        server_answer = command_handler(line, store)

        # Send the response to the client.
        client_socket.sendall(
            (server_answer + "\n").encode("utf-8")
        )

    # Keep any incomplete command for the next receive.
    return buffer

def main():
    server = socket_initialize()
    store = KeyValueStore()

    try:
        while True:
            client_socket, client_address = server.accept()
            print("Connected:", client_address)

            Thread(
                target=connection_handler,
                args=(client_socket, store),
                daemon=True
            ).start()

    finally:
        server.close()

if __name__ == "__main__":
    main()
