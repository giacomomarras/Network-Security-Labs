import asyncio
from pathlib import Path

from hypercorn.asyncio import serve
from hypercorn.config import Config

from handlers import app


PORT = 4433
CERT_DIR = Path(__file__).parent / "certificates"


async def main():
    config = Config()
    config.bind = [f"0.0.0.0:{PORT}"]       # HTTPS over TCP
    config.quic_bind = [f"0.0.0.0:{PORT}"]  # HTTP/3 over UDP
    config.certfile = str(CERT_DIR / "server.crt")
    config.keyfile = str(CERT_DIR / "server.key")
    config.alpn_protocols = ["h2", "http/1.1"]

    await serve(app, config)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
