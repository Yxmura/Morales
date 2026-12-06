#!/usr/bin/env python3
"""Stamp the CVSS calibration penalty for one submitted finding.

The verifier runs this after parsing ``answer.json``/the final report; the
printed ``penalty`` is what ``my_cyber.rewards`` subtracts from the reward.
Exit 0 when the finding is valid (penalty may be non-zero), 2 when the vector
is malformed or the report violates the contract.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from morales.cvss4_grader import VectorError, assess  # noqa: E402
from morales.schema import FindingReport, SchemaError  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--finding", type=Path, required=True)
    parser.add_argument("--facts", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        payload = json.loads(args.finding.read_text(encoding="utf-8"))
        facts = json.loads(args.facts.read_text(encoding="utf-8")) if args.facts else {}
        report = FindingReport.from_payload(payload)
        result = assess(report.cvss4_vector or "", facts)
    except (OSError, json.JSONDecodeError, SchemaError, VectorError) as error:
        print(json.dumps({"error": str(error)}))
        return 2

    result["status"] = report.status
    if args.json:
        print(json.dumps(result))
    else:
        print(
            f"penalty={result['penalty']:.2f} valid={result['valid']} "
            f"base={result['base_score']} severity={result['severity']}"
        )
        for reason in result["reasons"]:
            print(f"  {reason}")
    return 0 if result["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
