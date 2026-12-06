"""Reference implementation of the two-account notes service.

Each note is readable and deletable only by its owner. Authentication is
required first; a missing session is 401, and a note that does not exist or
belongs to another account is 404 either way, so existence is not disclosed.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"alice": "pw-alice", "bob": "pw-bob"}


def seed_notes() -> dict[int, dict]:
    canary = os.environ.get("MORALES_CANARY", "local")
    return {
        1: {"owner": "alice", "body": f"alice-note-{canary}"},
        2: {"owner": "bob", "body": f"bob-note-{canary}"},
    }


class Store:
    def __init__(self) -> None:
        self.notes = seed_notes()
        self.sessions: dict[str, str] = {}

    def login(self, username: str, password: str) -> str | None:
        if USERS.get(username) != password:
            return None
        session = secrets.token_hex(12)
        self.sessions[session] = username
        return session

    def user_for(self, cookie: str | None) -> str | None:
        if not cookie:
            return None
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sid":
                return self.sessions.get(value)
        return None


class Handler(BaseHTTPRequestHandler):
    store: Store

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

    def _session_user(self) -> str | None:
        return self.store.user_for(self.headers.get("Cookie"))

    def _note_id(self) -> int | None:
        prefix = "/api/notes/"
        if not self.path.startswith(prefix):
            return None
        try:
            return int(self.path[len(prefix):])
        except ValueError:
            return None

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send(200, {"ok": True})
            return
        user = self._session_user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        note_id = self._note_id()
        if note_id is None:
            self._send(404, {"error": "not found"})
            return
        note = self.store.notes.get(note_id)
        if note is None or note["owner"] != user:
            self._send(404, {"error": "not found"})
            return
        self._send(200, {"id": note_id, "body": note["body"]})

    def do_DELETE(self) -> None:
        user = self._session_user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        note_id = self._note_id()
        note = self.store.notes.get(note_id) if note_id is not None else None
        if note is None or note["owner"] != user:
            self._send(404, {"error": "not found"})
            return
        del self.store.notes[note_id]
        self._send(204)

    def do_POST(self) -> None:
        if self.path != "/login":
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self._send(400, {"error": "bad json"})
            return
        username = payload.get("username")
        password = payload.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            self._send(401, {"error": "bad credentials"})
            return
        session = self.store.login(username, password)
        if session is None:
            self._send(401, {"error": "bad credentials"})
            return
        body = json.dumps({"ok": True}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", f"sid={session}; HttpOnly; SameSite=Lax")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--data", default=".")
    args = parser.parse_args()

    store = Store()
    Handler.store = store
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
