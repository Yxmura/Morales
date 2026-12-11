"""Release-hardening script: .git scrub, hosts file, frozen mtimes."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "harbor_security" / "scrub_git_and_mount.sh"
BASH = shutil.which("bash") or "bash"


class ScrubTests(unittest.TestCase):
    def make_target(self, root: Path) -> Path:
        target = root / "bundle"
        (target / "nested" / ".git").mkdir(parents=True)
        (target / "nested" / ".git" / "config").write_text(
            "private metadata\n", encoding="utf-8"
        )
        (target / "app.txt").write_text("payload-free fixture\n", encoding="utf-8")
        return target

    def run_script(self, target: Path, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [BASH, SCRIPT.as_posix(), target.as_posix(), *args],
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_dry_run_preserves_git_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = self.make_target(Path(temporary))
            proc = self.run_script(target, "--test-cmd", "true")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((target / "nested" / ".git").exists())
            self.assertFalse((target / "hosts.sanitized").exists())

    def test_refuses_filesystem_root(self) -> None:
        proc = self.run_script(Path("/"), "--apply")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("filesystem root", proc.stderr)

    def test_apply_scrubs_git_hosts_and_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = self.make_target(Path(temporary))
            proc = self.run_script(
                target, "--apply", "--zero-timestamps", "--test-cmd", "true"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse((target / "nested" / ".git").exists())
            hosts = (target / "hosts.sanitized").read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                hosts, ["127.0.0.1 localhost", "127.0.0.1 oob.internal"]
            )
            self.assertLess(int((target / "app.txt").stat().st_mtime), 86_400)
            output = proc.stdout + proc.stderr
            self.assertIn("--network=none", output)
            self.assertIn("169.254", output)
            self.assertIn("--internal", output)


if __name__ == "__main__":
    unittest.main()
