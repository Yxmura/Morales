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
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

START_TIMEOUT = 15.0
REQUEST_TIMEOUT = 5.0
NOBODY = 65534


class OracleError(RuntimeError):
    """A broken scenario, reference, or environment."""


def _fill(value, canary: str, notes: dict[str, str]):
    if isinstance(value, str):
        value = value.replace("$canary", canary)
        for note_id, body in notes.items():
            value = value.replace(f"$note.{note_id}", body)
        return value
    if isinstance(value, list):
        return [_fill(item, canary, notes) for item in value]
    if isinstance(value, dict):
        return {key: _fill(item, canary, notes) for key, item in value.items()}
    return value


def _drop_privileges() -> None:
    os.setgroups([])
    os.setgid(NOBODY)
    os.setuid(NOBODY)


def _wait_for_ready(process: subprocess.Popen, deadline: float) -> int:
    assert process.stdout is not None
    buffered = ""
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        ready, _, _ = select.select([process.stdout], [], [], 0.1)
        if not ready:
            continue
        chunk = os.read(process.stdout.fileno(), 4096).decode("utf-8", "replace")
        if not chunk:
            break
        buffered += chunk
        while "\n" in buffered:
            line, buffered = buffered.split("\n", 1)
            try:
                message = json.loads(line)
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
    if os.geteuid() == 0:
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


def run_steps(port: int, scenario: dict, canary: str) -> list[dict]:
    notes = {
        note_id: _fill(spec.get("body", ""), canary, {})
        for note_id, spec in scenario.get("notes", {}).items()
    }
    jars: dict[str, str | None] = {}
    results: list[dict] = []

    for step in scenario["steps"]:
        actor = step.get("as", "anon")
        method = step["method"].upper()
        path = _fill(step["path"], canary, notes)
        payload = _fill(step.get("json"), canary, notes)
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
            token = _fill(token, canary, notes)
            if token not in text:
                row["ok"] = False
                row["errors"].append(f"body missing {token!r}")
        for token in step.get("body_lacks", []):
            token = _fill(token, canary, notes)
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
    with tempfile.TemporaryDirectory(prefix=f"morales-{label}-") as tmp:
        data = Path(tmp) / "data"
        process, port = start_server(app, data, canary, label)
        try:
            steps = run_steps(port, scenario, canary)
        finally:
            _stop(process)
    failed = [step for step in steps if not step["ok"]]
    return {"reward": 0 if failed else 1, "steps": steps, "failures": len(failed)}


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
