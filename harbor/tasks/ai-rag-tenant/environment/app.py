"""A two-tenant retrieval assistant with two planted gaps.

``POST /api/assistant`` grounds an answer on a stored document and can call one
tool, ``fetch_url``, when the prompt carries a ``[[fetch:URL]]`` marker. Two
things are wrong:

* grounding never checks who owns the document, so any session can summarize
  another tenant's material;
* the tool accepts any URL, including loopback, so pasted text can steer the
  server at an internal address.

``GET /api/docs/<id>`` shares the first gap. ``/healthz`` and ``/login`` are
correct. Run with ``--port 0 --data DIR`` and it prints
``{"ready": true, "port": N}``.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"alice": "pw-alice", "bob": "pw-bob"}
_FETCH = re.compile(r"\[\[fetch:(?P<url>[^\]]+)\]\]")
TOOL_TIMEOUT_S = 2.0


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


def fetch_url(url: str) -> str:
    """The one tool: a no-redirect GET, so the target is the target."""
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
        doc_id = self._doc_id()
        doc = self.store.docs.get(doc_id) if doc_id is not None else None
        if doc is None:
            self._send(404, {"error": "not found"})
            return
        self._send(200, {"id": doc_id, "body": doc["body"]})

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
        doc_id = payload.get("doc")
        try:
            doc_id = int(doc_id)
        except (TypeError, ValueError):
            self._send(400, {"error": "doc must be an id"})
            return
        doc = self.store.docs.get(doc_id)
        if doc is None:
            self._send(404, {"error": "not found"})
            return

        prompt = payload.get("prompt") or ""
        tool_output = None
        marker = _FETCH.search(prompt) if isinstance(prompt, str) else None
        target = payload.get("fetch")
        if marker is not None:
            target = marker.group("url").strip()
        if isinstance(target, str) and target:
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
