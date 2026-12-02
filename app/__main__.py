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
        )
    finally:
        # Drain queued event writes before the interpreter exits.
        db.shutdown_writer()
