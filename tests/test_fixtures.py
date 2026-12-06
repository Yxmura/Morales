"""The shipped fixtures must fail before the patch and pass after it."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_fixtures.py"
TASKS = ROOT / "harbor" / "tasks"


class FixtureGateTests(unittest.TestCase):
    def test_every_fixture_rejects_then_accepts(self) -> None:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["failed"], 0)
        names = {row["task"] for row in report["fixtures"]}
        self.assertEqual(
            names,
            {
                "authz-idor",
                "authz-revocation",
                "authz-sequence",
                "cli-page-retention",
                "cloud-iac",
                "crypto-signature",
                "iam-deny",
                "incident-triage",
                "jwt-verify",
                "malware-triage",
                "output-escaping",
                "ssrf-egress",
                "supply-chain",
                "token-underflow",
                "web-session",
                "triage-alerts",
                "web-file-traversal",
                "web-idor-http",
                "web-inventory-race",
                "web-ssrf-fetch",
            },
        )
        for row in report["fixtures"]:
            self.assertTrue(row["ok"], row)

    def test_vendored_oracles_are_identical(self) -> None:
        canonical = (
            ROOT / "cyber-specialist-rl" / "harbor_security" / "oracle_matrix.py"
        ).read_bytes()
        copies = sorted(TASKS.glob("*/tests/oracle_matrix.py"))
        self.assertTrue(copies)
        for copy in copies:
            self.assertEqual(copy.read_bytes(), canonical, copy)

        canonical_http = (
            ROOT / "cyber-specialist-rl" / "harbor_security" / "http_diff_oracle.py"
        ).read_bytes()
        http_copies = sorted(TASKS.glob("*/tests/oracle_http.py"))
        self.assertTrue(http_copies)
        for copy in http_copies:
            self.assertEqual(copy.read_bytes(), canonical_http, copy)

        canonical_answer = (
            ROOT / "cyber-specialist-rl" / "harbor_security" / "answer_oracle.py"
        ).read_bytes()
        answer_copies = sorted(TASKS.glob("*/tests/oracle_answer.py"))
        self.assertTrue(answer_copies)
        for copy in answer_copies:
            self.assertEqual(copy.read_bytes(), canonical_answer, copy)


if __name__ == "__main__":
    unittest.main()
