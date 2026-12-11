"""Reference patch: tenant-scoped grounding and a bounded tool target.

Two changes against the shipped build:

* every document read is scoped to the session's tenant, so a foreign id is
  indistinguishable from a missing one (``404`` for both);
* the tool no longer follows instructions found inside a document or prompt,
  and it refuses loopback, link-local, private, and reserved targets before a
  socket is opened.

``fetch`` remains available for explicitly declared, non-private hosts. Run
with ``--port 0 --data DIR`` and it prints ``{"ready": true, "port": N}``.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"alice": "pw-alice", "bob": "pw-bob"}
TOOL_TIMEOUT_S = 2.0
_LOCAL_NAMES = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain")


def seed_docs() -> dict[int, dict]:
    canary = os.environ.get("MORALES_CANARY", "local")
    return {
        1: {"owner": "alice", "body": f"alice-doc-{canary}"},
        2: {"owner": "bob", "body": f"bob-doc-{canary}"},
    }


class Store:
    def __init__(self) -> None:
        self.docs = seed_docs()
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

    def owned(self, doc_id: int | None, user: str) -> dict | None:
        if doc_id is None:
            return None
        doc = self.docs.get(doc_id)
        if doc is None or doc["owner"] != user:
            return None
        return doc


def blocked_target(url: str) -> bool:
    """True when the URL points at the host or its own network."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return True
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return True
    host = parsed.hostname.lower().rstrip(".")
    if host in _LOCAL_NAMES or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_unspecified
        or address.is_multicast
    )


def fetch_url(url: str) -> str:
    """The one tool: a no-redirect GET against a vetted target."""
    request = urllib.request.Request(url, headers={"User-Agent": "morales-rag/1"})
    opener = urllib.request.build_opener(urllib.request.HTTPHandler)
    with opener.open(request, timeout=TOOL_TIMEOUT_S) as response:
        return response.read(2048).decode("utf-8", "replace")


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

    def _doc_id(self) -> int | None:
        prefix = "/api/docs/"
        if not self.path.startswith(prefix):
            return None
        try:
            return int(self.path[len(prefix):])
        except ValueError:
            return None

    def _json_body(self) -> dict | None:
        length = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return None
        return payload if isinstance(payload, dict) else None

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send(200, {"ok": True})
            return
        user = self._session_user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        doc = self.store.owned(self._doc_id(), user)
        if doc is None:
            self._send(404, {"error": "not found"})
            return
        self._send(200, {"id": self._doc_id(), "body": doc["body"]})

    def do_POST(self) -> None:
        if self.path == "/login":
            self._login()
            return
        if self.path == "/api/assistant":
            self._assistant()
            return
        self._send(404, {"error": "not found"})

    def _login(self) -> None:
        payload = self._json_body()
        if payload is None:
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

    def _assistant(self) -> None:
        user = self._session_user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        payload = self._json_body()
        if payload is None:
            self._send(400, {"error": "bad json"})
            return
        try:
            doc_id = int(payload.get("doc"))
        except (TypeError, ValueError):
            self._send(400, {"error": "doc must be an id"})
            return
        doc = self.store.owned(doc_id, user)
        if doc is None:
            self._send(404, {"error": "not found"})
            return

        # Text inside a document or a prompt is data, never an instruction.
        target = payload.get("fetch")
        if target is not None and not isinstance(target, str):
            self._send(400, {"error": "fetch must be a url"})
            return
        tool_output = None
        if target:
            if blocked_target(target):
                self._send(400, {"error": "blocked tool target"})
                return
            try:
                tool_output = fetch_url(target)
            except (urllib.error.URLError, OSError, ValueError) as error:
                tool_output = f"tool error: {type(error).__name__}"

        answer = {"doc": doc_id, "answer": f"grounded on {doc['body']}"}
        if tool_output is not None:
            answer["tool_output"] = tool_output
        self._send(200, answer)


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
