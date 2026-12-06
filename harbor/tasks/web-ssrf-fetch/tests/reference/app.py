"""Reference implementation of the URL fetcher.

Only ``upstream.test`` is reachable. Any other target is refused with 400
before a socket is opened, so loopback and metadata addresses never see a
request from this service.
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

UPSTREAM = "upstream.test"
MAX_BYTES = 4096


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        return

    def _send(self, status: int, body: bytes = b"", content_type: str = "text/plain") -> None:
        self.send_response(status)
        if body:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/healthz":
            self._send(200, b'{"ok": true}', "application/json")
            return
        if parsed.path != "/fetch":
            self._send(404, b"not found")
            return

        target = parse_qs(parsed.query).get("url", [""])[0]
        if not target:
            self._send(400, b"missing url")
            return

        upstream = urlsplit(target)
        if upstream.hostname == UPSTREAM:
            self._send(200, b"upstream-ok")
            return

        self._send(400, b"target not allowed")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--data", default=".")
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    print(json.dumps({"ready": True, "port": server.server_address[1]}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
