# 1.1 Build an HTTPS server using TLS 
# 1.2 Use a self-signed certificate -> self_signed.crt + self_signed.key
# 1.3 It must inlcude: server.netsec.lab among its DNS SAN 
# 1.4 The certificate must be valid (NotBefore < ca.crt < NotAfter)
# 
# 
# 2.1 Login with a session cookie
# 2.2 Implement POST /login -> valid/invalid behaviour
# 2.3 Implement GET /me with cookie -> valid/invalid behaviour
# 
# 
# 3.1 Use mTLS (Mutual Transport Layer Security) to authenticate 

from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl
import json
import secrets
from http.cookies import SimpleCookie
from threading import Thread


# --- Configuration ---
BASE_DIR = Path(__file__).resolve().parent

HOST = "0.0.0.0"
HTTPS_PORT = 8443
MTLS_PORT = 8444

CERT_FILE = BASE_DIR / "self_signed.crt"
KEY_FILE = BASE_DIR / "self_signed.key"
CA_FILE = BASE_DIR / "ca.crt"

PASSWORD = "netsec"

# In-memory session store: session ID -> username
SESSIONS = {}


class JSONRequestHandler(BaseHTTPRequestHandler):
    """Shared HTTP utilities"""
    def send_json(self, status, data):
        body = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


# Points 1 & 2: HTTPS and session login
class RequestHandler(JSONRequestHandler):

    def do_GET(self):
        if self.path == "/":
            body = b"The HTTPS server is running\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path != "/me":
            self.send_json(404, {"error": "Not found"})
            return

        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))

        session_cookie = cookie.get("session")
        session_id = session_cookie.value if session_cookie else None
        username = SESSIONS.get(session_id)

        if username is None:
            self.send_json(401, {"error": "Unauthorized"})
            return

        self.send_json(200, {"user": username})

    def do_POST(self):
        if self.path != "/login":
            self.send_json(404, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(length))
        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {"error": "Invalid JSON"})
            return

        if not isinstance(data, dict):
            self.send_json(400, {"error": "Invalid JSON"})
            return

        username = data.get("user")
        password = data.get("password")

        if not isinstance(username, str) or not username.strip():
            self.send_json(400, {"error": "Invalid username"})
            return

        if password != PASSWORD:
            self.send_json(401, {"error": "Unauthorized"})
            return

        session_id = secrets.token_urlsafe(32)
        SESSIONS[session_id] = username

        body = json.dumps(
            {"message": "Login successful"}
        ).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Set-Cookie",
            f"session={session_id}; Path=/; Secure; HttpOnly; SameSite=Strict",
        )
        self.end_headers()
        self.wfile.write(body)


# Point 3: Mutual TLS authentication
class MTLSRequestHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        if self.path != "/whoami":
            self.send_error(404, "Not Found")
            return

        # TLS verifies the client certificate during the handshake.
        cert = self.connection.getpeercert()

        if not cert:
            self.send_error(401, "Client certificate required")
            return

        # Extract the client's Common Name (CN).
        common_name = None

        for rdn in cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    common_name = value
                    break
            if common_name is not None:
                break

        if common_name is None:
            self.send_error(400, "Client certificate has no CN")
            return

        body = common_name.encode("utf-8")

        self.send_response(200)
        self.send_header(
            "Content-Type",
            "text/plain; charset=utf-8",
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def configure_tls_context(require_client_certificate=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    context.load_cert_chain(
        certfile=str(CERT_FILE),
        keyfile=str(KEY_FILE),
    )

    if require_client_certificate:
        context.load_verify_locations(cafile=str(CA_FILE))
        context.verify_mode = ssl.CERT_REQUIRED

    return context


def create_server(port, handler, require_client_certificate=False):
    server_class = (
        ThreadingHTTPServer
        if require_client_certificate
        else HTTPServer
    )

    server = server_class((HOST, port), handler)
    context = configure_tls_context(require_client_certificate)

    server.socket = context.wrap_socket(
        server.socket,
        server_side=True,
    )

    return server


# Application entry point
def main():
    https_server = create_server(
        HTTPS_PORT,
        RequestHandler,
    )

    mtls_server = create_server(
        MTLS_PORT,
        MTLSRequestHandler,
        require_client_certificate=True,
    )

    Thread(
        target=https_server.serve_forever,
        daemon=True,
    ).start()

    print(f"HTTPS server listening on port {HTTPS_PORT}")
    print(f"mTLS server listening on port {MTLS_PORT}")

    try:
        mtls_server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping servers...")
    finally:
        https_server.shutdown()
        https_server.server_close()
        mtls_server.server_close()


if __name__ == "__main__":
    main()
