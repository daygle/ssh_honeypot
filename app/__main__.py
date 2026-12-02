"""Entry point: `python -m app`."""

import uvicorn

from . import config, db

if __name__ == "__main__":
    try:
        uvicorn.run(
            "app.web:app",
            host=config.WEB_HOST,
            port=config.WEB_PORT,
            log_level="info",
            server_header=False,
            # The app resolves X-Forwarded-For itself, and only for peers in
            # TRUSTED_PROXIES. uvicorn's default trusts the header from any
            # loopback peer, which would let a local reverse proxy (or a direct
            # client) set the address the app judges first-run setup by.
            proxy_headers=False,
        )
    finally:
        # Drain queued event writes before the interpreter exits.
        db.shutdown_writer()
