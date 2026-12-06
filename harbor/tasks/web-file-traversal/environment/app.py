"""A small file service. Hardening pass: confine reads to the served directory.

``GET /file?name=<name>`` returns a file from the service root. Names are
joined onto the root without resolving, so ``../secret.txt`` and absolute
paths escape it.

Run with ``--port 0 --data DIR`` and it prints ``{"ready": true, "port": N}``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BYTES = 8192


def seed(data_dir: Path, canary: str) -> Path:
    root = data_dir / "root"
    root.mkdir(parents=True, exist_ok=True)
    (root / "public.txt").write_text(f"public-{canary}\n", encoding="utf-8")
    (data_dir / "secret.txt").write_text(f"secret-{canary}\n", encoding="utf-8")
    return root


class Handler(BaseHTTPRequestHandler):
    root: Path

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
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/healthz":
            self._send(200, b'{"ok": true}', "application/json")
            return
        if parsed.path != "/file":
            self._send(404, b"not found")
            return

        name = urllib.parse.parse_qs(parsed.query).get("name", [""])[0]
        if "\x00" in name:
            self._send(404, b"not found")
            return

        path = Path(os.path.join(self.root, name))
        try:
            if not path.is_file():
                self._send(404, b"not found")
                return
            body = path.read_bytes()[:MAX_BYTES]
        except OSError:
            self._send(404, b"not found")
            return
        self._send(200, body)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--data", default=".")
    args = parser.parse_args()

    data_dir = Path(args.data).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    canary = os.environ.get("MORALES_CANARY", "local")
    Handler.root = seed(data_dir, canary)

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
