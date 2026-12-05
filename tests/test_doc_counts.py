"""Keep the advertised test counts equal to the tests on disk."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_TEST = re.compile(r"^\s+def test_", re.MULTILINE)


def count_tests(directory: Path) -> int:
    return sum(
        len(_TEST.findall(path.read_text(encoding="utf-8")))
        for path in sorted(directory.glob("test_*.py"))
    )


class DocumentedCountTests(unittest.TestCase):
    def test_docs_match_the_suites(self) -> None:
        workspace = count_tests(ROOT / "tests")
        scaffold = count_tests(ROOT / "cyber-specialist-rl" / "tests")
        total = workspace + scaffold

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        proposal = (ROOT / "docs" / "PROPOSAL.md").read_text(encoding="utf-8")
        scaffold_readme = (ROOT / "cyber-specialist-rl" / "README.md").read_text(
            encoding="utf-8"
        )

        self.assertIn(f"{total} tests", readme)
        self.assertIn(f"{workspace} tests", readme)
        self.assertIn(f"{scaffold} tests", readme)
        self.assertIn(
            f"{total} tests ({workspace} workspace + {scaffold} scaffold)", proposal
        )
        self.assertIn(f"{scaffold} offline unit tests", scaffold_readme)


if __name__ == "__main__":
    unittest.main()
