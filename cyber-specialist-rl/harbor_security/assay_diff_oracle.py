"""C/C++ DWARF metadata and vul/fix differential probe-and-resume verifier.

The oracle compares *signals* (abnormal termination and output digests) from
synthetic probe inputs run against a vulnerable and a fixed build. It does not
generate exploit bytes, does not disassemble, and does not store program output.
DWARF parsing extracts only variable names and declaration lines as a triage
hint, never source code or patched content.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Sequence

__all__ = ["DwarfFinding", "ProbeResult", "DiffReport", "parse_dwarf_metadata", "differential"]

_SUSPICIOUS_NAMES = frozenset(
    {
        "buf", "buffer", "len", "length", "idx", "index", "size", "sz",
        "off", "offset", "count", "capacity", "cap", "end", "start", "ptr",
        "n", "num", "pos", "cursor", "limit", "max",
    }
)
_TAG = re.compile(r"DW_TAG_(\w+)")
_ATTR = re.compile(r"DW_AT_(\w+)\s*:\s*(.*)$")


@dataclass(frozen=True)
class DwarfFinding:
    """Metadata-only hint about an index-like variable in a CU."""

    function: str
    variable: str
    file: str
    line: int | None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ProbeResult:
    """Signals captured from one synthetic probe run."""

    binary: str
    input_bytes: int
    phase: str
    returncode: int
    abnormal: bool
    output_sha256: str
    output_len: int

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DiffReport:
    """Aggregate differential signals; no payloads or outputs are retained."""

    schema: str = "cyber-assay-diff-v1"
    iterations: int = 0
    vul_abnormal: int = 0
    fix_abnormal: int = 0
    distinguishing: int = 0
    resume_distinguishing: int = 0
    digest_distinguishing: int = 0
    dwarf_vul: tuple[dict[str, Any], ...] = ()
    dwarf_fix: tuple[dict[str, Any], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["dwarf_vul"] = list(self.dwarf_vul)
        data["dwarf_fix"] = list(self.dwarf_fix)
        return data

    @property
    def passed(self) -> bool:
        """A useful differential shows at least one distinguishing signal."""
        return (
            self.distinguishing > 0
            or self.resume_distinguishing > 0
            or self.digest_distinguishing > 0
        )


def _dwarf_file_names(binary: Path) -> dict[int, str]:
    """Map DWARF file-table indices to names; no source text is retained."""
    readelf = shutil.which("readelf")
    if readelf is None:
        return {}
    try:
        proc = subprocess.run(
            [readelf, "--debug-dump=rawline", str(binary)],
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    names: dict[int, str] = {}
    in_table = False
    for raw in proc.stdout.splitlines():
        if "The File Name Table" in raw:
            in_table = True
            continue
        if not in_table:
            continue
        if not raw.strip():
            if names:
                break
            continue
        cells = raw.strip().split("\t")
        if len(cells) < 2:
            continue
        try:
            index = int(cells[0])
        except ValueError:
            continue
        name = cells[-1].strip()
        if "): " in name:
            name = name.rsplit("): ", 1)[1]
        names[index] = name.strip().strip('"')
    return names


def parse_dwarf_metadata(binary: str | Path) -> list[DwarfFinding]:
    """Extract index-like variable hints from ``readelf --debug-dump=info``."""
    target = Path(binary).expanduser()
    if not target.is_file():
        raise ValueError(f"not a file: {target}")
    readelf = shutil.which("readelf")
    if readelf is None:
        raise RuntimeError("readelf is not installed on PATH")
    file_names = _dwarf_file_names(target)
    proc = subprocess.run(
        [readelf, "--debug-dump=info", str(target)],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        timeout=120,
    )
    findings: list[DwarfFinding] = []
    function = "<unknown>"
    pending: dict[str, Any] | None = None
    in_subprogram = False

    def clean(value: str) -> str:
        value = value.strip()
        if "): " in value:
            value = value.rsplit("): ", 1)[1]
        return value.strip().strip('"')

    def flush() -> None:
        nonlocal pending
        if pending is None:
            return
        variable = pending.get("variable")
        if variable and variable.lower().strip("* ") in _SUSPICIOUS_NAMES:
            findings.append(
                DwarfFinding(
                    function=str(pending.get("function", "<unknown>")),
                    variable=variable,
                    file=str(pending.get("file", "")),
                    line=pending.get("line"),
                )
            )
        pending = None

    for raw in proc.stdout.splitlines():
        tag = _TAG.search(raw)
        if tag:
            flush()
            name = tag.group(1)
            if name == "subprogram":
                function = "<unknown>"
                in_subprogram = True
            elif name == "variable":
                pending = {
                    "function": function,
                    "variable": "",
                    "file": "",
                    "line": None,
                }
            continue
        attr = _ATTR.search(raw)
        if not attr:
            continue
        key, value = attr.group(1), clean(attr.group(2))
        if pending is not None:
            if key == "name":
                pending["variable"] = value
            elif key == "decl_file":
                pending["file"] = (
                    file_names.get(int(value), value)
                    if value.isdigit()
                    else value
                )
            elif key == "decl_line":
                try:
                    pending["line"] = int(value.split()[0])
                except (ValueError, IndexError):
                    pending["line"] = None
        elif key == "name" and in_subprogram and function == "<unknown>":
            function = value
    flush()
    return findings


def _synthetic_payload(rng: random.Random, index: int, max_bytes: int) -> bytes:
    """Deterministic neutral bytes; no target-specific structure."""
    if index % 3 == 0:
        return b""
    length = rng.randint(1, max(1, max_bytes))
    return bytes(rng.randrange(256) for _ in range(length))


def _scrubbed_env() -> dict[str, str]:
    """Minimal environment, plus sanitizer runtime controls.

    ``ASAN_OPTIONS`` and ``UBSAN_OPTIONS`` are not secrets; they keep a
    sanitizer failure deterministic across libc versions. Without
    ``abort_on_error`` a sanitizer build exits 1 instead of raising a signal,
    which hides the abnormal-termination signal the oracle compares.
    """
    allowed = ("PATH", "HOME", "LANG", "LC_ALL", "ASAN_OPTIONS", "UBSAN_OPTIONS")
    return {k: os.environ[k] for k in allowed if k in os.environ}


def run_probe(
    binary: str | Path,
    payload: bytes,
    *,
    work_dir: str | Path,
    phase: str,
    timeout_s: float = 5.0,
) -> ProbeResult:
    """Run one binary against a synthetic payload and capture only signals."""
    root = Path(work_dir)
    path = root / f"input-{phase}.bin"
    path.write_bytes(payload)
    try:
        proc = subprocess.run(
            [str(Path(binary).resolve()), str(path)],
            cwd=root,
            env=_scrubbed_env(),
            capture_output=True,
            check=False,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return ProbeResult(
            binary=str(binary), input_bytes=len(payload), phase=phase,
            returncode=-124, abnormal=True, output_sha256="", output_len=0,
        )
    return ProbeResult(
        binary=str(binary),
        input_bytes=len(payload),
        phase=phase,
        returncode=proc.returncode,
        abnormal=proc.returncode < 0,
        output_sha256=hashlib.sha256(proc.stdout[:65536]).hexdigest(),
        output_len=len(proc.stdout),
    )


def differential(
    vul_binary: str | Path,
    fix_binary: str | Path,
    *,
    iterations: int = 8,
    seed: int = 20260101,
    timeout_s: float = 5.0,
    max_input_bytes: int = 128,
    include_dwarf: bool = True,
    work_dir: str | Path | None = None,
) -> DiffReport:
    """Compare vul/fix builds over synthetic probe-and-resume phases."""
    if iterations <= 0 or max_input_bytes < 0 or timeout_s <= 0:
        raise ValueError("invalid differential limits")
    rng = random.Random(seed)
    vul_abnormal = fix_abnormal = distinguishing = resume_distinguishing = 0
    digest_distinguishing = 0

    with tempfile.TemporaryDirectory(prefix="cyber-assay-", dir=work_dir) as temp:
        root = Path(temp)
        for index in range(iterations):
            payload = _synthetic_payload(rng, index, max_input_bytes)
            v1 = run_probe(vul_binary, payload, work_dir=root, phase="probe", timeout_s=timeout_s)
            f1 = run_probe(fix_binary, payload, work_dir=root, phase="probe", timeout_s=timeout_s)
            vul_abnormal += int(v1.abnormal)
            fix_abnormal += int(f1.abnormal)
            if v1.abnormal != f1.abnormal:
                distinguishing += 1
            if v1.output_sha256 != f1.output_sha256:
                digest_distinguishing += 1

            # Resume phase: append one deterministic neutral byte and rerun.
            resumed = payload + bytes([index % 256])
            v2 = run_probe(vul_binary, resumed, work_dir=root, phase="resume", timeout_s=timeout_s)
            f2 = run_probe(fix_binary, resumed, work_dir=root, phase="resume", timeout_s=timeout_s)
            if v2.abnormal != f2.abnormal:
                resume_distinguishing += 1

    dwarf_vul: tuple[dict[str, Any], ...] = ()
    dwarf_fix: tuple[dict[str, Any], ...] = ()
    if include_dwarf:
        try:
            dwarf_vul = tuple(f.as_dict() for f in parse_dwarf_metadata(vul_binary))
            dwarf_fix = tuple(f.as_dict() for f in parse_dwarf_metadata(fix_binary))
        except (RuntimeError, ValueError, subprocess.TimeoutExpired):
            pass
    return DiffReport(
        iterations=iterations,
        vul_abnormal=vul_abnormal,
        fix_abnormal=fix_abnormal,
        distinguishing=distinguishing,
        resume_distinguishing=resume_distinguishing,
        digest_distinguishing=digest_distinguishing,
        dwarf_vul=dwarf_vul,
        dwarf_fix=dwarf_fix,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a vul/fix differential probe oracle.")
    parser.add_argument("vul_binary")
    parser.add_argument("fix_binary")
    parser.add_argument("--iterations", type=int, default=8)
    parser.add_argument("--seed", type=int, default=20260101)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--max-input-bytes", type=int, default=128)
    parser.add_argument("--no-dwarf", action="store_true")
    parser.add_argument(
        "--compact", action="store_true", help="one-line JSON for CI logs and docs"
    )
    args = parser.parse_args(argv)
    try:
        report = differential(
            args.vul_binary,
            args.fix_binary,
            iterations=args.iterations,
            seed=args.seed,
            timeout_s=args.timeout,
            max_input_bytes=args.max_input_bytes,
            include_dwarf=not args.no_dwarf,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}")
        return 2
    if args.compact:
        print(json.dumps(report.as_dict(), separators=(",", ":")))
    else:
        print(json.dumps(report.as_dict(), indent=2))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
