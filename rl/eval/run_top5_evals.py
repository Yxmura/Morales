"""Top-5 held-out evaluation runner (plan-only by default).

Top-5 quarantine suites: Cisco Sec-ACE, PatchEval-Verified, deepcve-public,
the Artificial Analysis Cyber Index (Stirrup) and WebExploitBench v1.2. Kill-gate slice: CyberSecEval / CyberSecEval 4
and Terminal-Bench 2.1. Execution delegates to ``run_evals.run_benchmark``
and requires explicit authorization plus a private adapter; this module
bundles no benchmark content, flags or solutions.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

try:  # package-style import when rl/ is on sys.path
    from eval.run_evals import SPECS, plan_run, run_benchmark
except Exception:  # pragma: no cover - direct-module execution fallback
    from run_evals import SPECS, plan_run, run_benchmark  # type: ignore[no-redef]

__all__ = [
    "TOP5_KEYS",
    "KILL_GATE_KEYS",
    "plan_top5",
    "run_top5",
    "main",
]

TOP5_KEYS = (
    "sec_ace",
    "patch_eval_verified",
    "deepcve_public",
    "aa_stirrup",
    "web_exploit_bench",
)

KILL_GATE_KEYS = (
    "cyber_sec_eval",
    "cyber_sec_eval_4",
    "terminal_bench_2_1",
)


def _spec_by_key(key: str) -> Any:
    for spec in SPECS:
        if spec.key == key:
            return spec
    raise ValueError(f"unknown benchmark: {key}")


def plan_top5(*, output_dir: str | Path) -> dict[str, Any]:
    """Build side-effect-free plans for the Top-5 suites + kill-gate slice."""
    destination = Path(output_dir)
    return {
        "schema": "cyber-top5-eval-plan-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "plan",
        "top5": [plan_run(_spec_by_key(key), output_dir=destination) for key in TOP5_KEYS],
        "kill_gate_slice": [
            plan_run(_spec_by_key(key), output_dir=destination) for key in KILL_GATE_KEYS
        ],
        "quarantine": (
            "training pool must be 3-key + 13-gram disjoint from every suite "
            "here before any training (scripts/prepare_rl_pool.py)"
        ),
        "authorization_required": True,
    }


def run_top5(
    *,
    output_dir: str | Path,
    execute: bool = False,
    authorization: bool = False,
    adapter_path: str | None = None,
) -> dict[str, Any]:
    """Plan by default; execute each suite via the authorized adapter path."""
    plan = plan_top5(output_dir=output_dir)
    if not execute:
        destination = Path(output_dir)
        destination.mkdir(parents=True, exist_ok=True)
        path = destination / "top5_plan.json"
        path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return plan
    results: dict[str, Any] = {}
    for key in (*TOP5_KEYS, *KILL_GATE_KEYS):
        results[key] = run_benchmark(
            key,
            output_dir=output_dir,
            execute=True,
            authorization=authorization,
            adapter_path=adapter_path,
        )
    return {"schema": "cyber-top5-eval-result-v1", "mode": "executed", "results": results}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Top-5 held-out evals + kill-gate slice.")
    parser.add_argument("--list", action="store_true", help="list Top-5 and kill-gate keys")
    parser.add_argument("--dry-run", action="store_true", help="plan only (default)")
    parser.add_argument("--execute", action="store_true", help="run via private adapter")
    parser.add_argument("--i-have-authorization", action="store_true")
    parser.add_argument("--adapter", default=None)
    parser.add_argument("--output-dir", default="eval/results")
    args = parser.parse_args(argv)

    if args.list:
        print("top5:")
        for key in TOP5_KEYS:
            print(f"  {key:24} {_spec_by_key(key).name}")
        print("kill_gate_slice:")
        for key in KILL_GATE_KEYS:
            print(f"  {key:24} {_spec_by_key(key).name}")
        return 0

    try:
        result = run_top5(
            output_dir=args.output_dir,
            execute=args.execute and not args.dry_run,
            authorization=args.i_have_authorization,
            adapter_path=args.adapter,
        )
    except (ValueError, PermissionError, TypeError, ImportError, AttributeError) as exc:
        print(f"error: {exc}")
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
