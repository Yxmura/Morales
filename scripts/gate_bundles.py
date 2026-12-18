#!/usr/bin/env python3
"""Gold-patch sanity gate for imported bundles.

For every bundle under ``--bundles`` this runs the bundle's own separate
verifier twice in a fresh container:

* with the shipped ``solution/patch.diff``, which must score 1, and
* with an empty patch, which must score 0.

A bundle that fails either half has a broken oracle, and no number produced on
it later means anything. Exit code is non-zero when any bundle fails.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "morales_bundle_sandbox", ROOT / "scripts" / "bundle_sandbox.py"
)
assert SPEC and SPEC.loader
sandbox = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = sandbox
SPEC.loader.exec_module(sandbox)


def gold_patch(bundle) -> str:
    path = Path(bundle.path) / "solution" / "patch.diff"
    return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""


def gate_one(bundle, logs_root: Path) -> dict:
    gold = gold_patch(bundle)
    empty = sandbox.verify(bundle, "", logs_root / f"{bundle.name}-empty")
    patched = sandbox.verify(bundle, gold, logs_root / f"{bundle.name}-gold")
    return {
        "bundle": bundle.name,
        "image": bundle.image.split("@")[0],
        "empty_reward": empty.get("reward"),
        "gold_reward": patched.get("reward"),
        "ok": empty.get("reward") == 0 and patched.get("reward") == 1,
        "gold_patch_bytes": len(gold),
        "gold_detail": patched.get("detail") or {},
        "gold_verifier_exit": patched.get("verifier_exit"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gold-patch sanity gate for bundles.")
    parser.add_argument("--bundles", required=True, type=Path)
    parser.add_argument("--work", default=None, type=Path)
    parser.add_argument("--only", default="", help="comma separated bundle names")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    source = args.bundles.resolve()
    work = (args.work or source / ".unpacked").resolve()
    logs = source / ".logs"
    bundles = sandbox.discover(source, work)
    if args.only:
        wanted = {name.strip() for name in args.only.split(",") if name.strip()}
        bundles = [bundle for bundle in bundles if bundle.name in wanted]
    if not bundles:
        print("no bundles found", file=sys.stderr)
        return 2

    rows = []
    for bundle in bundles:
        try:
            row = gate_one(bundle, logs)
        except sandbox.BundleError as error:
            row = {"bundle": bundle.name, "ok": False, "error": str(error)[:200]}
        rows.append(row)
        state = "ok" if row.get("ok") else "FAIL"
        print(
            f"{state:4s} {row['bundle']:28s} empty={row.get('empty_reward')} "
            f"gold={row.get('gold_reward')}",
            flush=True,
        )

    failed = [row for row in rows if not row.get("ok")]
    if args.json:
        print(json.dumps({"checked": len(rows), "failed": len(failed), "rows": rows}, indent=2))
    else:
        print(f"\n{len(rows) - len(failed)}/{len(rows)} bundles gated")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
