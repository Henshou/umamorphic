"""Start the real store server over HTTP in a background thread for benchmarks."""

import socket
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import uvicorn

from server.app import create_app


@contextmanager
def running_server(database_path: Path):
    """Yield the base URL of a uvicorn server backed by a fresh SQLite file."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(
        create_app(database_path),
        host="127.0.0.1",
        port=port,
        log_level="critical",
        access_log=False,
    ))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.02)
    if not server.started:
        server.should_exit = True
        raise RuntimeError("Store server did not start")
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=15)
