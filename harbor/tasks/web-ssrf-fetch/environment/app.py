"""A URL fetcher used by an internal dashboard. Harden the outbound policy.

``GET /fetch?url=<url>`` returns the upstream body. The only permitted
upstream is ``upstream.test``; anything else must be refused without a
request. The shipped version fetches whatever it is given.

Run with ``--port 0 --data DIR``; it prints ``{"ready": true, "port": N}``.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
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

        try:
            with urllib.request.urlopen(target, timeout=2) as response:
                body = response.read(MAX_BYTES)
        except Exception:
            self._send(502, b"upstream error")
            return
        self._send(200, body)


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
