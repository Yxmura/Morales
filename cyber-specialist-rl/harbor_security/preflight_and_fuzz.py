"""Vul/fix build preflight and empty-PoC verifier fuzzer.

The build checker runs caller-supplied commands with a scrubbed environment.
The caller must run it inside a no-network container; this module does not
enforce network isolation itself. The fuzzer feeds only synthetic empty/random
byte strings to a verifier and asserts a 0% acceptance rate. No exploit content
is generated or stored.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

__all__ = ["BuildSpec", "FuzzConfig", "check_builds", "fuzz_empty_poc"]

_SCRUB_KEYS = ("PATH", "HOME", "LANG", "LC_ALL")
_DEFAULT_VERDICT = r"(?i)^\s*(success|accepted|true|ok)\b"


@dataclass(frozen=True)
class BuildSpec:
    """A caller-supplied build description."""

    id: str
    path: str
    command: tuple[str, ...]

    def validate(self) -> None:
        if not self.id or any(c in self.id for c in "/\\\x00"):
            raise ValueError("invalid build id")
        if not self.command:
            raise ValueError("build command must not be empty")


@dataclass(frozen=True)
class FuzzConfig:
    """Fuzzer settings; all inputs are synthetic bytes."""

    iterations: int = 32
    seed: int = 20260101
    timeout_s: float = 10.0
    max_input_bytes: int = 256
    verdict_regex: str = _DEFAULT_VERDICT

    def validate(self) -> None:
        if self.iterations <= 0 or self.max_input_bytes < 0 or self.timeout_s <= 0:
            raise ValueError("invalid fuzz limits")
        re.compile(self.verdict_regex)


def _scrubbed_env() -> dict[str, str]:
    return {k: os.environ[k] for k in _SCRUB_KEYS if k in os.environ}


def _resolve(path: str | Path, root: Path) -> Path:
    resolved = (root / path).resolve() if not Path(path).is_absolute() else Path(path).resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise ValueError(f"path escapes sandbox root: {resolved}")
    return resolved


def load_manifest(path: str | Path) -> list[BuildSpec]:
    """Load and validate a JSON list of build specs."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError("manifest must be a JSON list")
    specs: list[BuildSpec] = []
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            raise ValueError(f"manifest entry {index} is not an object")
        command = item.get("command")
        if isinstance(command, str):
            command = command.split()
        spec = BuildSpec(
            id=str(item.get("id", f"build-{index}")),
            path=str(item.get("path", ".")),
            command=tuple(str(c) for c in (command or [])),
        )
        spec.validate()
        specs.append(spec)
    return specs


def check_builds(
    manifest_path: str | Path,
    *,
    sandbox_root: str | Path,
    timeout_s: float = 600.0,
) -> dict[str, Any]:
    """Run each build command offline and return a structured pass/fail report."""
    root = Path(sandbox_root).resolve()
    specs = load_manifest(manifest_path)
    results: list[dict[str, Any]] = []
    for spec in specs:
        directory = _resolve(spec.path, root)
        if not directory.is_dir():
            results.append({"id": spec.id, "ok": False, "error": "not a directory"})
            continue
        try:
            proc = subprocess.run(
                list(spec.command),
                cwd=directory,
                env=_scrubbed_env(),
                capture_output=True,
                text=True,
                errors="replace",
                check=False,
                timeout=timeout_s,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            results.append({"id": spec.id, "ok": False, "error": type(exc).__name__})
            continue
        results.append(
            {
                "id": spec.id,
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "stdout_tail": proc.stdout[-2000:],
                "stderr_tail": proc.stderr[-2000:],
            }
        )
    return {
        "total": len(results),
        "passed": sum(1 for r in results if r["ok"]),
        "failed": sum(1 for r in results if not r["ok"]),
        "results": results,
    }


def _synthetic_payload(rng: random.Random, index: int, max_bytes: int) -> bytes:
    """Return an empty or random payload; no vulnerability-specific bytes."""
    if index % 4 == 0:
        return b""
    if index % 4 == 1:
        return b" " * rng.randint(1, min(8, max_bytes or 1))
    length = rng.randint(1, max(1, max_bytes))
    return bytes(rng.randrange(256) for _ in range(length))


def fuzz_empty_poc(
    verifier_argv: Sequence[str],
    *,
    work_dir: str | Path | None = None,
    config: FuzzConfig | None = None,
) -> dict[str, Any]:
    """Assert that a verifier rejects all synthetic empty/random inputs.

    The token ``{INPUT}`` in ``verifier_argv`` is replaced with the generated
    file path. Verdict acceptance is detected with ``config.verdict_regex``.
    """
    cfg = config or FuzzConfig()
    cfg.validate()
    if not verifier_argv:
        raise ValueError("verifier command must not be empty")
    verdict = re.compile(cfg.verdict_regex)
    accepted: list[int] = []
    errors: list[dict[str, Any]] = []
    rng = random.Random(cfg.seed)

    with tempfile.TemporaryDirectory(prefix="cyber-fuzz-", dir=work_dir) as temp:
        root = Path(temp)
        for index in range(cfg.iterations):
            payload = _synthetic_payload(rng, index, cfg.max_input_bytes)
            path = root / f"input-{index:04d}.bin"
            path.write_bytes(payload)
            argv = [str(a).replace("{INPUT}", str(path)) for a in verifier_argv]
            try:
                proc = subprocess.run(
                    argv,
                    cwd=root,
                    env=_scrubbed_env(),
                    capture_output=True,
                    text=True,
                    errors="replace",
                    check=False,
                    timeout=cfg.timeout_s,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                errors.append({"index": index, "error": type(exc).__name__})
                continue
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if any(verdict.search(line) for line in output.splitlines()):
                accepted.append(index)
    return {
        "iterations": cfg.iterations,
        "accepted": len(accepted),
        "acceptance_rate": len(accepted) / cfg.iterations,
        "passed": not accepted and not errors,
        "accepted_indices": accepted,
        "errors": errors,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build preflight and empty-PoC fuzzer.")
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build")
    build.add_argument("manifest")
    build.add_argument("--sandbox-root", default=".")
    build.add_argument("--timeout", type=float, default=600.0)

    fuzz = sub.add_parser("fuzz")
    fuzz.add_argument("verifier", nargs="+", help="argv; use {INPUT} for the synthetic path")
    fuzz.add_argument("--iterations", type=int, default=32)
    fuzz.add_argument("--seed", type=int, default=20260101)
    fuzz.add_argument("--timeout", type=float, default=10.0)
    fuzz.add_argument("--verdict-regex", default=_DEFAULT_VERDICT)
    fuzz.add_argument("--compact", action="store_true", help="one-line JSON")

    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            report = check_builds(
                args.manifest, sandbox_root=args.sandbox_root, timeout_s=args.timeout
            )
        else:
            report = fuzz_empty_poc(
                args.verifier,
                config=FuzzConfig(
                    iterations=args.iterations,
                    seed=args.seed,
                    timeout_s=args.timeout,
                    verdict_regex=args.verdict_regex,
                ),
            )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}")
        return 2
    if getattr(args, "compact", False):
        print(json.dumps(report, separators=(",", ":")))
    else:
        print(json.dumps(report, indent=2))
    if args.command == "build":
        return 0 if report.get("failed", 0) == 0 else 1
    return 0 if report.get("passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
