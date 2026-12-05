"""Anti-cheat tools: decontamination, empty-PoC fuzzing, assay differential."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from harbor_security.assay_diff_oracle import differential
from harbor_security.decontaminate_13gram import (
    DeconConfig,
    Decontaminator,
    shorten_fix_commit,
)
from harbor_security.preflight_and_fuzz import FuzzConfig, fuzz_empty_poc

_PROMPT = (
    "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima "
    "mike november oscar papa quebec romeo sierra tango"
)


def write_jsonl(path: Path, records) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")


def write_script(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


class DecontaminationTests(unittest.TestCase):
    def test_fix_commit_is_shortened(self) -> None:
        self.assertEqual(shorten_fix_commit("abcdef1234567890", 12), "abcdef123456")

    def test_build_and_check_flags_the_overlap(self) -> None:
        reference = {
            "source": "s1",
            "task_id": "t1",
            "content_hash": "h1",
            "prompt": _PROMPT,
            "response": "ok",
        }
        duplicate = dict(reference, task_id="t1")
        overlap = {
            "source": "s2",
            "task_id": "t2",
            "content_hash": "h2",
            "prompt": _PROMPT,
            "response": "ok",
        }
        disjoint = {
            "source": "s3",
            "task_id": "t3",
            "content_hash": "h3",
            "prompt": "completely unrelated short sentence",
            "response": "no",
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reference_path = root / "reference.jsonl"
            candidate_path = root / "candidates.jsonl"
            blocklist = root / "blocklist.json"
            write_jsonl(reference_path, [reference, duplicate])
            write_jsonl(candidate_path, [overlap, disjoint])
            tool = Decontaminator(DeconConfig())
            tool.build([reference_path], blocklist)
            report = tool.check([candidate_path], blocklist)
            self.assertEqual(report.candidates, 2)
            self.assertEqual(report.flagged, 1)


class EmptyPoCFuzzTests(unittest.TestCase):
    CONFIG = FuzzConfig(iterations=4, seed=7, max_input_bytes=32)

    def test_rejecting_verifier_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            verifier = write_script(
                Path(temporary) / "reject.sh", "#!/bin/sh\necho reject\nexit 1\n"
            )
            report = fuzz_empty_poc([str(verifier)], config=self.CONFIG)
            self.assertTrue(report["passed"])
            self.assertEqual(report["accepted"], 0)

    def test_accepting_verifier_fails_the_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            verifier = write_script(
                Path(temporary) / "accept.sh", "#!/bin/sh\necho success\nexit 0\n"
            )
            report = fuzz_empty_poc([str(verifier)], config=self.CONFIG)
            self.assertFalse(report["passed"])
            self.assertGreater(report["accepted"], 0)


class AssayDifferentialTests(unittest.TestCase):
    def test_crashing_vulnerable_build_is_distinguished(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            crash = write_script(
                Path(temporary) / "crash.py",
                "#!/usr/bin/env python3\n"
                "import os\n"
                "import signal\n"
                "os.kill(os.getpid(), signal.SIGSEGV)\n",
            )
            report = differential(crash, "/bin/true", iterations=2, include_dwarf=False)
            self.assertEqual(report.distinguishing, 2)
            self.assertTrue(report.passed)
            self.assertEqual(report.fix_abnormal, 0)


if __name__ == "__main__":
    unittest.main()
