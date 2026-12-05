"""Guard the public Tier-1 boundary: no weights, corpora, secrets, or IPs."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from harbor_security.launch_guard import check_text

_FORBIDDEN_SUFFIXES = {
    ".jsonl",
    ".safetensors",
    ".gguf",
    ".pt",
    ".pth",
    ".ckpt",
    ".distcp",
    ".sqlite3",
    ".db",
    ".pem",
    ".key",
    ".pcap",
    ".har",
}
_FORBIDDEN_DIRS = {
    "checkpoints",
    "weights",
    "traces",
    "training_data",
    "datasets",
    "rollouts",
    "torch_dist",
    "wrapped",
}
_TEXT_SUFFIXES = {".py", ".sh", ".yaml", ".yml", ".md", ".toml", ".txt", ".cfg"}


def shipped_files():
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT)
        if "__pycache__" in relative.parts or relative.parts[0] == "tests":
            continue
        yield path, relative


class ReleaseBoundaryTests(unittest.TestCase):
    def test_no_private_artifact_paths(self) -> None:
        for path, relative in shipped_files():
            with self.subTest(path=str(relative)):
                self.assertNotIn(path.suffix.lower(), _FORBIDDEN_SUFFIXES)
                self.assertEqual(_FORBIDDEN_DIRS & set(relative.parts), set())

    def test_no_credentials_or_public_ips_in_shipped_text(self) -> None:
        for path, relative in shipped_files():
            if path.suffix.lower() not in _TEXT_SUFFIXES and path.name != ".gitignore":
                continue
            with self.subTest(path=str(relative)):
                report = check_text(
                    path.read_text(encoding="utf-8", errors="replace"),
                    label=str(relative),
                )
                self.assertTrue(report.ok, report.errors)

    def test_private_tier2_names_are_not_shipped(self) -> None:
        names = {path.name for path, _ in shipped_files()}
        for forbidden in (
            "train_450.jsonl",
            "eval_holdout.jsonl",
            "manifest.json",
        ):
            self.assertNotIn(forbidden, names)


if __name__ == "__main__":
    unittest.main()
