"""The verifier-side stamp matches the grader and the reward contract."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "score_finding.py"

VECTOR = (
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
)


def finding(vector: str = VECTOR) -> dict:
    return {
        "status": "CONFIRMED",
        "confidence_p": 0.9,
        "cvss4_vector": vector,
        "affected_files_or_endpoints": ["src/parser.c:142"],
        "proof_artifact_path": "/workspace/poc",
        "coverage_summary_table": "attack_graph.visited_probes",
    }


class ScoreFindingTests(unittest.TestCase):
    def run_script(self, finding_payload: dict, facts: dict) -> subprocess.CompletedProcess:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            found = Path(tmp) / "finding.json"
            facts_path = Path(tmp) / "facts.json"
            found.write_text(json.dumps(finding_payload))
            facts_path.write_text(json.dumps(facts))
            return subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--finding",
                    str(found),
                    "--facts",
                    str(facts_path),
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

    def test_authenticated_claim_is_penalised(self) -> None:
        result = self.run_script(finding(), {"authenticated": True})
        self.assertEqual(result.returncode, 0)
        report = json.loads(result.stdout)
        self.assertEqual(report["penalty"], 0.15)
        self.assertEqual(report["status"], "CONFIRMED")
        self.assertEqual(report["base_score"], 9.3)
        self.assertEqual(report["severity"], "Critical")

    def test_malformed_vector_exits_two(self) -> None:
        result = self.run_script(finding("CVSS:3.1/AV:N"), {})
        self.assertEqual(result.returncode, 2)
        self.assertIn("error", json.loads(result.stdout))


if __name__ == "__main__":
    unittest.main()
