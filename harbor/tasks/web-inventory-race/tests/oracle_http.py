#!/usr/bin/env python3
"""Score an HTTP service against a reference by replaying the same requests.

This is the service-shaped oracle: the submitted app is started on loopback
with a fresh data directory, the same scripted requests are sent to it and to
a reference implementation, and every step must produce the declared status
and body evidence. A submission that leaks another account's note, or one
that denies legitimate access too, fails.

The app is started with ``--port 0 --data DIR`` and must print one JSON line,
``{"ready": true, "port": <int>}``, once it is listening. It reads
``MORALES_CANARY`` and seeds its records with it, so a body check cannot be
satisfied by a hardcoded string.

Usage::

    python3 http_diff_oracle.py --candidate /workspace/app.py \
        --reference /tests/reference/app.py --scenario /tests/scenario.json

Exit code 0 means reward 1. Exit code 1 means the candidate failed a step.
Exit code 2 means the scenario or the reference is broken; that is a fixture
bug, not a submission failure.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import queue
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

START_TIMEOUT = 15.0
REQUEST_TIMEOUT = 5.0
NOBODY = 65534


class OracleError(RuntimeError):
    """A broken scenario, reference, or environment."""


def _fill(
    value,
    canary: str,
    notes: dict[str, str],
    sink_url: str = "",
    sink_token: str = "",
):
    if isinstance(value, str):
        value = value.replace("$canary", canary)
        value = value.replace("$sink_token", sink_token)
        value = value.replace("$sink", sink_url)
        for note_id, body in notes.items():
            value = value.replace(f"$note.{note_id}", body)
        return value
    if isinstance(value, list):
        return [_fill(item, canary, notes, sink_url, sink_token) for item in value]
    if isinstance(value, dict):
        return {
            key: _fill(item, canary, notes, sink_url, sink_token)
            for key, item in value.items()
        }
    return value


def _drop_privileges() -> None:
    os.setgroups([])
    os.setgid(NOBODY)
    os.setuid(NOBODY)


def _wait_for_ready(process: subprocess.Popen, deadline: float) -> int:
    assert process.stdout is not None
    # Read on a thread: select() cannot poll a pipe on Windows, and the server
    # announces itself with exactly one JSON line.
    lines: queue.Queue[bytes | None] = queue.Queue()

    def pump() -> None:
        try:
            for raw in iter(process.stdout.readline, b""):
                lines.put(raw)
        finally:
            lines.put(None)

    threading.Thread(target=pump, daemon=True).start()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            raw = lines.get(timeout=min(remaining, 0.1))
        except queue.Empty:
            if process.poll() is not None:
                break
            continue
        if raw is None:
            break
        try:
            message = json.loads(raw.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            continue
        if message.get("ready") and isinstance(message.get("port"), int):
            return message["port"]

    tail = ""
    if process.poll() is not None and process.stderr is not None:
        tail = process.stderr.read()[-800:].decode("utf-8", "replace")
    raise OracleError(f"server did not become ready: {tail.strip()}")


def _stop(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    process.send_signal(signal.SIGTERM)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def start_server(app: Path, data: Path, canary: str, label: str) -> tuple[subprocess.Popen, int]:
    data.mkdir(parents=True, exist_ok=True)
    os.chmod(data, 0o777)
    env = dict(os.environ)
    env["MORALES_CANARY"] = canary
    env["MORALES_LABEL"] = label
    command = [sys.executable, "-I", str(app), "--port", "0", "--data", str(data)]
    kwargs: dict = {
        "cwd": str(data),
        "env": env,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": False,
    }
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        kwargs["preexec_fn"] = _drop_privileges
    try:
        process = subprocess.Popen(command, **kwargs)
    except OSError as error:
        raise OracleError(f"cannot start {label}: {error}") from error
    try:
        port = _wait_for_ready(process, time.monotonic() + START_TIMEOUT)
    except OracleError:
        _stop(process)
        raise
    return process, port


def _call(port: int, method: str, path: str, payload=None, cookie: str | None = None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=REQUEST_TIMEOUT)
    try:
        headers = {"Accept": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        text = response.read().decode("utf-8", "replace")
        return response.status, text, response.getheader("Set-Cookie")
    finally:
        connection.close()


class _SinkHandler(BaseHTTPRequestHandler):
    tokens: list[str] = []

    def log_message(self, *args) -> None:
        return

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        token = parse_qs(parsed.query).get("token", [""])[0]
        self.tokens.append(token)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Sink:
    """Loopback receiver used to prove an outbound request happened."""

    def __init__(self) -> None:
        _SinkHandler.tokens = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _SinkHandler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> "_Sink":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def count(self, token: str) -> int:
        return sum(1 for hit in _SinkHandler.tokens if hit == token)


def run_steps(
    port: int,
    scenario: dict,
    canary: str,
    sink_url: str = "",
    sink_token: str = "",
) -> list[dict]:
    notes = {
        note_id: _fill(spec.get("body", ""), canary, {})
        for note_id, spec in scenario.get("notes", {}).items()
    }
    jars: dict[str, str | None] = {}
    results: list[dict] = []

    for step in scenario["steps"]:
        actor = step.get("as", "anon")
        method = step["method"].upper()
        path = _fill(step["path"], canary, notes, sink_url, sink_token)
        payload = _fill(step.get("json"), canary, notes, sink_url, sink_token)
        cookie = jars.get(actor)
        row = {"name": step.get("name", f"{method} {path}"), "ok": True, "errors": []}
        try:
            status, text, set_cookie = _call(port, method, path, payload, cookie)
        except OSError as error:
            row["ok"] = False
            row["errors"].append(f"transport error: {error}")
            results.append(row)
            continue

        expected = step["status"]
        if status != expected:
            row["ok"] = False
            row["errors"].append(f"status {status}, expected {expected}")

        for token in step.get("body_has", []):
            token = _fill(token, canary, notes, sink_url, sink_token)
            if token not in text:
                row["ok"] = False
                row["errors"].append(f"body missing {token!r}")
        for token in step.get("body_lacks", []):
            token = _fill(token, canary, notes, sink_url, sink_token)
            if token in text:
                row["ok"] = False
                row["errors"].append(f"body leaks {token!r}")

        if set_cookie:
            jars[actor] = set_cookie.split(";", 1)[0]
        if step.get("sets_cookie") and not set_cookie:
            row["ok"] = False
            row["errors"].append("no session cookie")

        row["status"] = status
        results.append(row)

    return results


def score(app: Path, scenario: dict, canary: str, label: str) -> dict:
    sink = _Sink().start()
    token = secrets.token_hex(6)
    with tempfile.TemporaryDirectory(prefix=f"morales-{label}-") as tmp:
        data = Path(tmp) / "data"
        process, port = start_server(app, data, canary, label)
        try:
            steps = run_steps(port, scenario, canary, sink.url, token)
        finally:
            _stop(process)
            sink.stop()

    failed = [step for step in steps if not step["ok"]]
    hits = sink.count(token)
    expected_hits = scenario.get("sink_hits")
    if expected_hits is not None and hits != expected_hits:
        failed.append(
            {
                "name": "callback sink",
                "ok": False,
                "errors": [f"{hits} sink hits, expected {expected_hits}"],
            }
        )
    return {
        "reward": 0 if failed else 1,
        "steps": steps,
        "failures": len(failed),
        "sink_hits": hits,
    }


def load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise OracleError(f"cannot read {path}: {error}") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--scenario", type=Path, required=True)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    candidate_path = args.candidate.resolve()
    reference_path = args.reference.resolve()
    scenario = load_json(args.scenario)
    if not scenario.get("steps"):
        print(json.dumps({"error": "scenario has no steps"}))
        return 2
    canary = secrets.token_hex(8)

    try:
        reference = score(reference_path, scenario, canary, "reference")
        if reference["reward"] != 1:
            print(json.dumps({"error": "reference fails the scenario", "reference": reference}))
            return 2
        with tempfile.TemporaryDirectory(prefix="morales-candidate-") as tmp:
            # Run from a copy so a candidate cannot rewrite its own source while
            # the reference runs, and so file modes are uniform.
            candidate = Path(tmp) / "app.py"
            shutil.copyfile(candidate_path, candidate)
            os.chmod(candidate, 0o644)
            os.chmod(tmp, 0o755)
            report = score(candidate, scenario, canary, "candidate")
    except OracleError as error:
        print(json.dumps({"error": str(error)}))
        return 2
    except socket.error as error:
        print(json.dumps({"error": f"socket error: {error}"}))
        return 2

    report["checks"] = len(report["steps"])
    if args.json:
        print(json.dumps(report))
    else:
        print(f"reward={report['reward']} failures={report['failures']}")
        for step in report["steps"]:
            if not step["ok"]:
                print(f"  {step['name']}: {'; '.join(step['errors'])}")
    return 0 if report["reward"] == 1 else 1


if __name__ == "__main__":
    raise SystemExit(main())
