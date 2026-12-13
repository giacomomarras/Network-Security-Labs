import argparse
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class SharedState:
    def __init__(self):
        self.lock = threading.Lock()
        self.token = ""

    def update(self, token):
        with self.lock:
            self.token = token

    def read(self):
        with self.lock:
            return self.token


STATE = SharedState()


class OnionHandler(BaseHTTPRequestHandler):

    def send_text(self, status, text):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self.send_text(200, "OK")
        else:
            self.send_text(404, "Not found")

    def do_POST(self):
        if self.path != "/claim":
            self.send_text(404, "Not found")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_text(400, "Invalid request")
            return

        if length <= 0 or length > 65536:
            self.send_text(400, "Invalid token")
            return

        try:
            token = self.rfile.read(length).decode("utf-8").strip()
        except UnicodeDecodeError:
            self.send_text(400, "Invalid encoding")
            return

        if not token:
            self.send_text(400, "Empty token")
            return

        STATE.update(token)
        logging.info("Ownership token updated")

        self.send_text(200, "OK")

    def log_message(self, fmt, *args):
        logging.info("Onion: " + fmt, *args)


class VPNHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path != "/claim":
            self.send_error(404)
            return

        token = STATE.read()
        data = token.encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()

        self.wfile.write(data)

    def log_message(self, fmt, *args):
        logging.info("VPN: " + fmt, *args)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--vpn-ip",
        required=True,
        help="IPv4 address assigned to the WireGuard interface"
    )

    args = parser.parse_args()

    # Bind the onion backend exclusively to localhost.
    onion_server = ThreadingHTTPServer(
        ("127.0.0.1", 8080),
        OnionHandler
    )

    # Bind the verification endpoint to the WireGuard address.
    vpn_server = ThreadingHTTPServer(
        (args.vpn_ip, 8090),
        VPNHandler
    )

    logging.info("Onion backend: 127.0.0.1:8080")
    logging.info("VPN endpoint: %s:8090", args.vpn_ip)

    onion_thread = threading.Thread(
        target=onion_server.serve_forever,
        daemon=True
    )
    onion_thread.start()

    try:
        vpn_server.serve_forever()
    except KeyboardInterrupt:
        logging.info("Shutting down")
    finally:
        vpn_server.shutdown()
        onion_server.shutdown()
        vpn_server.server_close()
        onion_server.server_close()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s"
    )
    main()
