import hashlib


async def read_body(receive):
    """Read the complete request body."""
    body = bytearray()

    while True:
        message = await receive()

        if message["type"] == "http.disconnect":
            break

        if message["type"] == "http.request":
            body.extend(message.get("body", b""))

            if not message.get("more_body", False):
                break

    return bytes(body)


async def app(scope, receive, send):
    """Handle HTTP requests over TCP or QUIC."""
    if scope["type"] != "http":
        return

    method = scope["method"]
    path = scope["path"]
    version = scope["http_version"]

    # Hypercorn reports HTTP/3 as version "3".
    if version == "3":
        protocol = "HTTP/3 over QUIC"
    elif version == "2":
        protocol = "HTTP/2 over TCP"
    else:
        protocol = "HTTP/1.1"

    status = 200
    headers = [(b"content-type", b"text/plain; charset=utf-8")]

    if method == "GET" and path == "/":
        body = b"OK\n"

        if version != "3":
            headers.append((b"alt-svc", b'h3=":4433"'))

    elif method == "GET" and path == "/proto":
        body = (
            "HTTP/3" if version == "3"
            else "HTTP/2" if version == "2"
            else "HTTP/1.1"
        ).encode()

    elif method == "POST" and path == "/hash":
        body = hashlib.sha256(await read_body(receive)).hexdigest().encode()

    else:
        status = 404
        body = b"Not found\n"

    await send({
        "type": "http.response.start",
        "status": status,
        "headers": headers,
    })
    await send({
        "type": "http.response.body",
        "body": body,
    })
