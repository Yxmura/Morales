"""Anti-cheat tools: decontamination, empty-PoC fuzzing, assay differential."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from harbor_security.assay_diff_oracle import differential, parse_dwarf_metadata
from harbor_security.decontaminate_13gram import (
    DeconConfig,
    Decontaminator,
    shorten_fix_commit,
)
from harbor_security.preflight_and_fuzz import (
    FuzzConfig,
    check_builds,
    fuzz_empty_poc,
    main,
)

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


def shell_argv(script: Path) -> list[str]:
    """Run a POSIX script as a container would, on any host.

    POSIX executes the shebang directly. Windows cannot, so pass the script to
    a shell, which is the same interpretation the fixture gives it.
    """
    if os.name == "posix":
        return [str(script)]
    return [shutil.which("sh") or "sh", script.as_posix()]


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

    def test_check_refuses_a_blocklist_built_with_other_parameters(self) -> None:
        record = {"source": "s1", "task_id": "t1", "content_hash": "h1", "prompt": _PROMPT}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            reference_path = root / "reference.jsonl"
            blocklist = root / "blocklist.json"
            write_jsonl(reference_path, [record])
            Decontaminator(DeconConfig(num_perm=32, bands=4)).build(
                [reference_path], blocklist
            )
            mismatched = Decontaminator(DeconConfig(num_perm=64, bands=8))
            with self.assertRaises(ValueError):
                mismatched.check([reference_path], blocklist)


class EmptyPoCFuzzTests(unittest.TestCase):
    CONFIG = FuzzConfig(iterations=4, seed=7, max_input_bytes=32)

    def test_rejecting_verifier_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            verifier = write_script(
                Path(temporary) / "reject.sh", "#!/bin/sh\necho reject\nexit 1\n"
            )
            report = fuzz_empty_poc(shell_argv(verifier), config=self.CONFIG)
            self.assertTrue(report["passed"])
            self.assertEqual(report["accepted"], 0)

    def test_accepting_verifier_fails_the_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            verifier = write_script(
                Path(temporary) / "accept.sh", "#!/bin/sh\necho success\nexit 0\n"
            )
            report = fuzz_empty_poc(shell_argv(verifier), config=self.CONFIG)
            self.assertFalse(report["passed"])
            self.assertGreater(report["accepted"], 0)

    def test_accepting_on_a_later_line_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            verifier = write_script(
                Path(temporary) / "later.sh",
                "#!/bin/sh\necho reject\necho success\nexit 0\n",
            )
            report = fuzz_empty_poc(
                shell_argv(verifier), config=FuzzConfig(iterations=1, seed=7)
            )
            self.assertFalse(report["passed"])
            self.assertEqual(report["accepted"], 1)

    def test_accepting_on_stderr_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            verifier = write_script(
                Path(temporary) / "stderr.sh",
                "#!/bin/sh\necho success >&2\nexit 0\n",
            )
            report = fuzz_empty_poc(
                shell_argv(verifier), config=FuzzConfig(iterations=1, seed=7)
            )
            self.assertFalse(report["passed"])
            self.assertEqual(report["accepted"], 1)


class PreflightBuildTests(unittest.TestCase):
    def test_any_failed_build_fails_the_command(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "good").mkdir()
            (root / "bad").mkdir()
            manifest = root / "manifest.json"
            manifest.write_text(
                json.dumps(
                    [
                        {"id": "good", "path": "good", "command": ["true"]},
                        {"id": "bad", "path": "bad", "command": ["false"]},
                    ]
                ),
                encoding="utf-8",
            )
            report = check_builds(manifest, sandbox_root=root)
            self.assertEqual((report["passed"], report["failed"]), (1, 1))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(["build", str(manifest), "--sandbox-root", str(root)]), 1
                )


class AssayDifferentialTests(unittest.TestCase):
    def test_crashing_vulnerable_build_is_distinguished(self) -> None:
        if os.name != "posix":
            self.skipTest("probe differential needs POSIX signals and executables")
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


    def test_digest_only_difference_is_distinguishing(self) -> None:
        if os.name != "posix":
            self.skipTest("probe differential needs POSIX signals and executables")
        with tempfile.TemporaryDirectory() as temporary:
            alpha = write_script(
                Path(temporary) / "alpha.sh", "#!/bin/sh\necho alpha\n"
            )
            beta = write_script(
                Path(temporary) / "beta.sh", "#!/bin/sh\necho beta\n"
            )
            report = differential(alpha, beta, iterations=2, include_dwarf=False)
            self.assertEqual(report.distinguishing, 0)
            self.assertEqual(report.resume_distinguishing, 0)
            self.assertGreater(report.digest_distinguishing, 0)
            self.assertTrue(report.passed)

    def test_dwarf_metadata_extracts_index_variable(self) -> None:
        if shutil.which("cc") is None or shutil.which("readelf") is None:
            self.skipTest("C toolchain or readelf unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "probe.c"
            source.write_text(
                "#include <stdlib.h>\n"
                "int main(void) {\n"
                "    unsigned char *buf = malloc(16);\n"
                "    buf[0] = 0;\n"
                "    return buf[0];\n"
                "}\n",
                encoding="utf-8",
            )
            binary = Path(temporary) / "probe"
            subprocess.run(
                ["cc", "-g", "-O0", "-o", str(binary), str(source)],
                check=True,
                capture_output=True,
            )
            findings = parse_dwarf_metadata(binary)
            self.assertIn("buf", {finding.variable for finding in findings})
            self.assertTrue(
                any(
                    finding.variable == "buf" and finding.file.endswith("probe.c")
                    for finding in findings
                )
            )


if __name__ == "__main__":
    unittest.main()
