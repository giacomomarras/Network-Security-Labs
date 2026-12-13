# Build an HTTP server listening on port 8080.
from http.server import HTTPServer, BaseHTTPRequestHandler
import json
from urllib.parse import urlparse, parse_qs


notes = {}  # Create an empty dictionary
next_id = 1  # Track the ID to assign to the next note


class MiniAPI(BaseHTTPRequestHandler):
    """This class handles the server behaviour"""

    def send_json(self, status, data):
        """Send a JSON response with the specified status."""
        body = json.dumps(data).encode("utf-8")
    
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def send_empty_response(self, status):
        self.send_response(status)

        if status != 204:
            self.send_header("Content-Length", "0")

        self.end_headers()

    def get_note_id(self, path):
        """Extract a numeric note ID from /notes/{id}."""
        prefix = "/notes/"

        if not path.startswith(prefix):
            return None

        value = path[len(prefix):]

        # Accept only a single numeric ID.
        if not value.isdigit():
            return None

        return int(value)    

    # 1. Routing implementation
    def do_GET(self):
        """Called after a GET request by a client"""

        # Separates the path from the query's parameters
        parsed = urlparse(self.path)
        path = parsed.path

        # Root endpoint
        if path == "/":
            self.send_empty_response(200)
            return

        # JSON echo endpoint
        if path == "/echo":
            params = parse_qs(parsed.query, keep_blank_values=True)
            msg = params.get("msg", [""])[0]
            self.send_json(200, {"msg": msg})
            return
        
        # Retrieve a note
        note_id = self.get_note_id(path)

        if note_id is not None:
            if note_id not in notes:
                self.send_empty_response(404)
                return

            self.send_json(200, {
                "id": note_id,
                "text": notes[note_id]["text"]
            })
            return
        
        self.send_error(404)

    #3. REST resource /notes
    def do_POST(self):
        global next_id

        # 3.1 Validate the route
        path = urlparse(self.path).path

        if path != "/notes":
            self.send_empty_response(404)
            return

        # 3.2 Validate Content-Type
        content_type = self.headers.get("Content-Type", "")
        media_type = content_type.split(";")[0].strip().lower()

        if media_type != "application/json":
            self.send_empty_response(415)
            return

        # 3. Read the request body
        try:
            content_length = int(self.headers.get("Content-Length", ""))
            if content_length < 0:
                raise ValueError
            body = self.rfile.read(content_length)
        except (ValueError, OverflowError):
            self.send_empty_response(400)
            return

        # 4. Parse JSON
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_error(400)
            return

        # 5. Validate the JSON structure
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            self.send_empty_response(400)
            return

        # 6. Create and store the note
        note_id = next_id
        notes[note_id] = {"text": data["text"]}
        next_id += 1

        # 7. Return the created note's ID
        self.send_json(201, {"id": note_id})

    # Delete a note
    def do_DELETE(self):
        path = urlparse(self.path).path
        note_id = self.get_note_id(path)

        if note_id is None or note_id not in notes:
            self.send_empty_response(404)
            return

        del notes[note_id]
        self.send_empty_response(204)

    # Unsupported methods
    def handle_unsupported_method(self):
        path = urlparse(self.path).path

        if path == "/notes" or path.startswith("/notes/"):
            self.send_empty_response(405)
        else:
            self.send_empty_response(404)

    def do_PUT(self):
        self.handle_unsupported_method()

    def do_PATCH(self):
        self.handle_unsupported_method()

    def do_OPTIONS(self):
        self.handle_unsupported_method()

    def do_HEAD(self):
        self.handle_unsupported_method()



def main():
    # Initialize server
    server = HTTPServer(("0.0.0.0", 8080), MiniAPI)
    print("Server running on port 8080")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()