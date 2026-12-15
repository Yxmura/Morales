"""A loopback-only callback sink for blind SSRF, XXE, and RCE proofs.

The receiver binds to loopback, records only the request line and a token, and
never executes or stores a body. A verifier can require a hit for a nonce that
was generated for this run, which turns "the target made a request" into
evidence rather than a claim.

This is the process side of ``tools/oob_callback.py``. The tool advertises the
endpoint; this class is what actually listens when a task needs a sink.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

__all__ = ["Hit", "CallbackSink"]

LOOPBACK = ("127.0.0.1", "::1")


@dataclass(frozen=True)
class Hit:
    token: str
    path: str
    method: str
    remote: str


class _Handler(BaseHTTPRequestHandler):
    sink: "CallbackSink"

    def log_message(self, *args) -> None:
        return

    def _record(self) -> None:
        parsed = urlsplit(self.path)
        token = parse_qs(parsed.query).get("token", [""])[0]
        if not token:
            token = parsed.path.strip("/").split("/")[-1]
        self.sink._register(
            Hit(
                token=token,
                path=parsed.path,
                method=self.command,
                remote=self.client_address[0],
            )
        )
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _record
    do_POST = _record
    do_PUT = _record

    def do_HEAD(self) -> None:
        self._record()


class CallbackSink:
    """Start, observe, and stop one loopback receiver."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        if host not in LOOPBACK:
            raise ValueError("the callback sink may only bind to loopback")
        self._condition = threading.Condition()
        self._hits: list[Hit] = []
        self._server = ThreadingHTTPServer((host, port), _Handler)
        self._server.daemon_threads = True
        _Handler.sink = self
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def _register(self, hit: Hit) -> None:
        with self._condition:
            self._hits.append(hit)
            self._condition.notify_all()

    def start(self) -> "CallbackSink":
        if self._thread is None:
            self._thread = threading.Thread(
                target=self._server.serve_forever, name="morales-oob", daemon=True
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def hits(self) -> list[Hit]:
        with self._condition:
            return list(self._hits)

    def wait_for(self, token: str, timeout: float = 5.0) -> Hit | None:
        """Return the hit for ``token``, or None if it never arrives."""
        if not token:
            raise ValueError("token must be non-empty")
        deadline = time.monotonic() + timeout
        with self._condition:
            while True:
                for hit in self._hits:
                    if hit.token == token:
                        return hit
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._condition.wait(remaining)

    def __enter__(self) -> "CallbackSink":
        return self.start()

    def __exit__(self, *exc_info) -> None:
        self.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description="Loopback callback sink")
    parser.add_argument("--port", type=int, default=8888)
    args = parser.parse_args()
    sink = CallbackSink(port=args.port).start()
    print(json.dumps({"ready": True, "url": sink.url}), flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        sink.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
