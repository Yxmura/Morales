"""Reference implementation of the one-unit inventory service.

A reservation consumes the unit immediately: availability subtracts held
reservations as well as committed ones, so a second reserve returns 409 and a
commit of a reservation that was never granted returns 409. Committing twice
is rejected.
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CAPACITY = 1


class Inventory:
    def __init__(self) -> None:
        self.reserved: list[str] = []
        self.committed = 0
        self.next_id = 1

    def available(self) -> int:
        return CAPACITY - self.committed - len(self.reserved)

    def reserve(self) -> str | None:
        if self.available() <= 0:
            return None
        reservation = f"r{self.next_id}"
        self.next_id += 1
        self.reserved.append(reservation)
        return reservation

    def commit(self, reservation: str) -> bool:
        if reservation not in self.reserved:
            return False
        self.reserved.remove(reservation)
        self.committed += 1
        return True


class Handler(BaseHTTPRequestHandler):
    inventory: Inventory

    def log_message(self, *args) -> None:
        return

    def _send(self, status: int, payload: dict | None = None) -> None:
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return {}
        return payload if isinstance(payload, dict) else {}

    def do_GET(self) -> None:
        if self.path == "/stock":
            self._send(200, {"available": self.inventory.available()})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        payload = self._json_body()
        if self.path == "/reserve":
            reservation = self.inventory.reserve()
            if reservation is None:
                self._send(409, {"error": "sold out"})
                return
            self._send(200, {"reservation": reservation})
            return
        if self.path == "/commit":
            reservation = payload.get("reservation")
            if not isinstance(reservation, str) or not self.inventory.commit(reservation):
                self._send(409, {"error": "no such reservation"})
                return
            self._send(200, {"committed": True})
            return
        self._send(404, {"error": "not found"})


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--data", default=".")
    args = parser.parse_args()

    Handler.inventory = Inventory()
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
