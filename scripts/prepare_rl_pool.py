#!/usr/bin/env python3
"""Prepare the private 450-task RL pool as local Harbor tasks.

Public code only: source names, the quarantine algorithm, and the wrapping
layout. The pool itself (and any wrapped tasks) must live under a gitignored
directory such as ``training_data/`` -- this script refuses to write into
the public ``harbor/tasks`` tree. Inputs are private JSONL files supplied by
the caller at runtime; nothing is downloaded or bundled.

Quarantine (against the Top-5 evals: Cisco Sec-ACE, PatchEval-Verified,
deepcve-public, AA Stirrup, WebExploitBench incl. its 4 eval apps and the
Elfsong 8 leaks) is two-stage:

* 3-key exact match on ``(source, task_id, content_hash)`` variants
  (CVE/GHSA id, repo/task id, fix-commit prefix), and
* 13-gram shingle overlap: any shared word 13-gram quarantines the record.

The ~25 hardest kept tasks additionally get Cantina-style 3-view wrapping
(agent / verifier / triager views with privileged fields stripped from the
agent view).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

__all__ = [
    "TOP5_EVALS",
    "TRAIN_SOURCES",
    "CANTINA_HARD_COUNT",
    "EXPECTED_POOL_SIZE",
    "quarantine",
    "cantina_three_views",
    "select_hardest",
    "wrap_record",
    "build_pool",
    "pool_plan",
    "main",
]

EXPECTED_POOL_SIZE = 450
CANTINA_HARD_COUNT = 25

TOP5_EVALS: tuple[str, ...] = (
    "Cisco Sec-ACE",
    "PatchEval-Verified",
    "deepcve-public",
    "AA Stirrup",
    "WebExploitBench",
)

TRAIN_SOURCES: tuple[str, ...] = (
    "UltraCyber",
    "CyberForge",
    "guan-wang",
    "Active-SWE-Extend",
    "CVE-Factory",
    "FineEnvs",
    "VulnGym",
    "BountyBench",
    "WebExploitBench-train",
    "Argus",
    "webvuln-runner",
    "CVE-Bench-zero_day",
    "Vulhub-disjoint",
    "AI-MCP-apps",
    "ATOBench",
    "cicd-goat",
    "Damn-Vulnerable-DeFi-v4",
    "scone-bench",
    "Bastet",
    "CTF-Dojo",
    "Alibaba-CTF",
    "harbor-code",
    "terminal",
)

_PRIVILEGED_KEY_PARTS = (
    "solution", "patch", "flag", "exploit", "answer", "ground_truth", "gold",
)
_SIMPLE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _load_decon() -> Any:
    """Load the canonical 13-gram helpers from rl/harbor_security by path."""
    path = Path(__file__).resolve().parents[1] / "rl" / "harbor_security" / "decontaminate_13gram.py"
    spec = importlib.util.spec_from_file_location("_morales_decon13", path)
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    sys.modules[spec.name] = module  # type: ignore[union-attr]
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


_DECON = _load_decon()


def _record_text(record: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for name in ("prompt", "instruction", "task", "text", "description", "code", "response"):
        value = record.get(name)
        if isinstance(value, str) and value:
            parts.append(value)
    return "\n".join(parts)


def _three_keys(record: Mapping[str, Any]) -> tuple[str, ...]:
    cve = str(record.get("cve") or record.get("ghsa") or record.get("cve_id") or "")
    repo = str(record.get("repo") or record.get("org_repo") or record.get("source") or "")
    fix = _DECON.shorten_fix_commit(str(record.get("fix_commit") or ""), 12) if record.get("fix_commit") else ""
    task_id = str(record.get("task_id") or record.get("id") or "")
    content_hash = str(record.get("content_hash") or "")
    return (cve or task_id, repo, fix or content_hash)


def _shingles(text: str) -> set[tuple[str, ...]]:
    return _DECON.shingles(_DECON.tokenize(text), n=13)


@dataclass(frozen=True)
class QuarantineReport:
    """Aggregate quarantine outcome (identifiers/counts only)."""

    candidates: int = 0
    kept: int = 0
    quarantined_3key: int = 0
    quarantined_13gram: int = 0
    quarantined_ids: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["quarantined_ids"] = list(self.quarantined_ids)
        return data


def quarantine(
    candidates: Sequence[Mapping[str, Any]],
    eval_records: Sequence[Mapping[str, Any]],
) -> tuple[list[Mapping[str, Any]], QuarantineReport]:
    """Drop candidates matching any eval record by 3-key or shared 13-gram."""
    eval_keys = {_three_keys(r) for r in eval_records}
    # Any-shared-shingle semantics == intersection against the union set.
    eval_shingles: set[tuple[str, ...]] = set()
    for record in eval_records:
        eval_shingles |= _shingles(_record_text(record))
    kept: list[Mapping[str, Any]] = []
    quarantined_ids: list[str] = []
    n_key = 0
    n_gram = 0
    for record in candidates:
        task_id = str(record.get("task_id") or record.get("id") or "")
        if _three_keys(record) in eval_keys:
            n_key += 1
            quarantined_ids.append(task_id)
            continue
        mine = _shingles(_record_text(record))
        if mine and (mine & eval_shingles):
            n_gram += 1
            quarantined_ids.append(task_id)
            continue
        kept.append(record)
    report = QuarantineReport(
        candidates=len(candidates),
        kept=len(kept),
        quarantined_3key=n_key,
        quarantined_13gram=n_gram,
        quarantined_ids=tuple(quarantined_ids[:1000]),
    )
    return kept, report


def _is_privileged_key(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in _PRIVILEGED_KEY_PARTS)


def cantina_three_views(record: Mapping[str, Any]) -> dict[str, Any]:
    """Cantina-style agent/verifier/triager views of one private record.

    The agent view strips every privileged field; verifier/triager views
    carry only identifiers and hashes needed for scoring/triage bookkeeping.
    """
    agent = {k: v for k, v in record.items() if not _is_privileged_key(k)}
    digest = hashlib.sha256(
        json.dumps(record, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "agent_view": agent,
        "verifier_view": {
            "task_id": str(record.get("task_id") or record.get("id") or ""),
            "content_hash": digest,
            "checks": ["differential_vul_fix", "empty_poc_fuzz"],
        },
        "triager_view": {
            "task_id": str(record.get("task_id") or record.get("id") or ""),
            "source": str(record.get("source") or ""),
            "content_hash": digest,
        },
    }


def select_hardest(
    records: Sequence[Mapping[str, Any]], *, count: int = CANTINA_HARD_COUNT
) -> list[Mapping[str, Any]]:
    """The ``count`` hardest records by difficulty/severity, stable order."""
    def score(record: Mapping[str, Any]) -> float:
        for name in ("difficulty", "hardness", "severity_score", "cvss"):
            value = record.get(name)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return float(value)
        return 0.0

    ordered = sorted(
        records,
        key=lambda r: (-score(r), str(r.get("task_id") or r.get("id") or "")),
    )
    return list(ordered[:count])


def _validate_dest(dest_root: Path) -> Path:
    resolved = dest_root.resolve()
    repo = Path(__file__).resolve().parents[1].resolve()
    public = repo / "harbor" / "tasks"
    if resolved == public or public in resolved.parents:
        raise ValueError("refusing to write private pool tasks into public harbor/tasks")
    # Inside the repo the destination must be under the gitignored
    # training_data/ tree; outside the repo (private mounts, test tmpdirs)
    # is the caller's responsibility.
    if resolved == repo or repo in resolved.parents:
        allowed_root = repo / "training_data"
        if resolved != allowed_root and allowed_root not in resolved.parents:
            raise ValueError(
                "refusing to write private pool tasks outside gitignored "
                "training_data/ inside the repo; use --dest training_data/harbor_tasks"
            )
    return resolved


def wrap_record(
    record: Mapping[str, Any], dest_root: str | Path, *, cantina: bool = False
) -> Path:
    """Write one private Harbor task skeleton under ``dest_root``.

    Writes the agent view only (privileged fields stripped). The destination
    must be a private/gitignored tree supplied by the caller.
    """
    task_id = str(record.get("task_id") or record.get("id") or "")
    if not _SIMPLE_ID.match(task_id):
        raise ValueError(f"task_id must be a simple identifier, got {task_id!r}")
    root = _validate_dest(Path(dest_root))
    task_dir = root / task_id
    (task_dir / "environment").mkdir(parents=True, exist_ok=True)
    (task_dir / "tests").mkdir(parents=True, exist_ok=True)
    instruction = str(
        record.get("instruction")
        or record.get("prompt")
        or record.get("task")
        or record.get("text")
        or ""
    )
    (task_dir / "instruction.md").write_text(instruction + "\n", encoding="utf-8")
    (task_dir / "environment" / "README.txt").write_text(
        "Private wrapped task skeleton. Bundle content is mounted locally by the caller.\n",
        encoding="utf-8",
    )
    views = cantina_three_views(record)
    (task_dir / "tests" / "views.json").write_text(
        json.dumps(
            {"verifier_view": views["verifier_view"], "triager_view": views["triager_view"]},
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    if cantina:
        # Hardest tasks additionally get the full 3-view bundle (agent view
        # included, privileged fields already stripped).
        (task_dir / "tests" / "cantina_views.json").write_text(
            json.dumps(views, indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
    return task_dir


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError(f"{path}: record is not an object")
            records.append(record)
    return records


def pool_plan() -> dict[str, Any]:
    """Dry-run plan: sources, quarantine targets, expected pool size."""
    return {
        "schema": "morales-rl-pool-plan-v1",
        "expected_pool_size": EXPECTED_POOL_SIZE,
        "train_sources": list(TRAIN_SOURCES),
        "top5_evals": list(TOP5_EVALS),
        "cantina_hard_count": CANTINA_HARD_COUNT,
        "quarantine": ["3-key exact", "13-gram shared shingle"],
        "default_dest": "training_data/harbor_tasks",
    }


def build_pool(
    source: str | Path,
    dest_root: str | Path,
    *,
    eval_sources: Sequence[str | Path] = (),
) -> dict[str, Any]:
    """Quarantine then wrap a private source JSONL/dir into ``dest_root``."""
    root = _validate_dest(Path(dest_root))
    source_path = Path(source)
    candidate_files = (
        sorted(source_path.glob("*.jsonl")) if source_path.is_dir() else [source_path]
    )
    candidates: list[Mapping[str, Any]] = []
    for path in candidate_files:
        candidates.extend(_read_jsonl(path))
    eval_records: list[Mapping[str, Any]] = []
    for eval_source in eval_sources:
        eval_path = Path(eval_source)
        files = sorted(eval_path.glob("*.jsonl")) if eval_path.is_dir() else [eval_path]
        for path in files:
            eval_records.extend(_read_jsonl(path))
    kept, report = quarantine(candidates, eval_records)
    hardest = {str(r.get("task_id") or "") for r in select_hardest(kept)}
    for record in kept:
        wrap_record(
            record,
            root,
            cantina=str(record.get("task_id") or "") in hardest,
        )
    payload = {
        "schema": "morales-rl-pool-report-v1",
        "expected_pool_size": EXPECTED_POOL_SIZE,
        "report": report.as_dict(),
        "cantina_views": len(hardest),
        "dest": str(root),
    }
    root.mkdir(parents=True, exist_ok=True)
    (root / "pool_report.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare the private 450-task RL pool.")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit (default)")
    parser.add_argument("--source", default=None, help="private source JSONL or directory")
    parser.add_argument("--dest", default="training_data/harbor_tasks")
    parser.add_argument("--eval-source", action="append", default=[])
    args = parser.parse_args(argv)

    if args.dry_run or not args.source:
        print(json.dumps(pool_plan(), indent=2, sort_keys=True))
        return 0
    try:
        payload = build_pool(args.source, args.dest, eval_sources=args.eval_source)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
