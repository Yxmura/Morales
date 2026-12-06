"""CVSS v4.0 base scores must match the specification's reference tables."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from morales.cvss4 import (  # noqa: E402
    BASE_VALUES,
    MAX_COMPOSED,
    SCORE,
    VectorError,
    base_score,
    macro_vector,
    parse_vector,
    score,
    severity,
)

SPEC_EXAMPLES = {
    # All host-impacted remote code execution: 9.3 Critical.
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.3,
    # Local administrative compromise: high, not critical.
    "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 8.5,
    # Authenticated low-impact read: medium.
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N": 5.3,
    # Environmental tuning on top of base metrics.
    "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:A/VC:H/VI:L/VA:H/SC:H/SI:H/SA:H/CR:L/IR:M/AR:H/E:U": 4.2,
    # Adjacent, high complexity, limited scope: low.
    "CVSS:4.0/AV:A/AC:H/AT:P/PR:H/UI:P/VC:L/VI:N/VA:N/SC:L/SI:N/SA:N": 1.0,
    # No impact at all is zero, whatever the attack vector.
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N": 0.0,
    "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N": 0.0,
}


def highest_severity_vector(macro: str) -> str | None:
    """Build the most severe vector inside one MacroVector, if the tables have it."""
    digits = [int(char) for char in macro]
    eq3, eq6 = digits[2], digits[5]
    try:
        parts = (
            MAX_COMPOSED["eq1"][digits[0]][0]
            + MAX_COMPOSED["eq2"][digits[1]][0]
            + MAX_COMPOSED["eq3"][eq3][eq6][0]
            + MAX_COMPOSED["eq4"][digits[3]][0]
            + MAX_COMPOSED["eq5"][digits[4]][0]
        )
    except (KeyError, IndexError):
        return None
    fields = []
    for chunk in parts.split("/"):
        if not chunk:
            continue
        key, _, value = chunk.partition(":")
        fields.append(f"{key}:{value}")
    return "CVSS:4.0/" + "/".join(fields)


class VectorParsingTests(unittest.TestCase):
    def test_base_metrics_are_required_and_optional_metrics_default_to_x(self) -> None:
        metrics = parse_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
        )
        self.assertEqual(metrics["E"], "X")
        self.assertEqual(metrics["CR"], "X")

    def test_malformed_vectors_are_rejected(self) -> None:
        base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
        for vector in (
            "",
            "CVSS:3.1/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
            base.replace("PR:N", "PR:X"),
            base.replace("AV:N", "AV:N/AV:N"),
            base + "/ZZ:Q",
            base.replace("/SA:N", ""),
            base + "/",
        ):
            with self.assertRaises(VectorError, msg=vector):
                parse_vector(vector)

    def test_optional_defaults_match_their_worst_case(self) -> None:
        base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
        self.assertEqual(base_score(base + "/E:X/CR:X"), base_score(base + "/E:A/CR:H"))
        self.assertEqual(base_score(base + "/E:P"), base_score(base + "/E:P/CR:X"))

    def test_score_accepts_parsed_metrics(self) -> None:
        vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
        self.assertEqual(base_score(parse_vector(vector)), base_score(vector))


class SpecificationTableTests(unittest.TestCase):
    def test_every_macro_vector_scores_its_table_value(self) -> None:
        self.assertEqual(len(SCORE), 270)
        checked = 0
        skipped: list[str] = []
        for macro, expected in SCORE.items():
            vector = highest_severity_vector(macro)
            if vector is None:
                skipped.append(macro)
                continue
            try:
                metrics = parse_vector(vector)
            except VectorError:
                # EQ4's representative uses the modified-only safety values.
                skipped.append(macro)
                continue
            self.assertEqual(macro_vector(metrics), macro, vector)
            self.assertEqual(base_score(vector), expected, vector)
            checked += 1
        self.assertEqual(checked + len(skipped), 270)
        # Only MacroVectors that base metrics cannot reach are skipped: EQ4=0
        # needs MSI/MSA=S, which exists only as a modified metric.
        for macro in skipped:
            self.assertEqual(macro[3], "0", macro)
        self.assertEqual(checked, 180)

    def test_spec_examples(self) -> None:
        for vector, expected in SPEC_EXAMPLES.items():
            self.assertEqual(base_score(vector), expected, vector)

    def test_scores_stay_in_range(self) -> None:
        # A deterministic walk over the value tables, not a random sample.
        for av in BASE_VALUES["AV"]:
            for pr in BASE_VALUES["PR"]:
                for ui in BASE_VALUES["UI"]:
                    for vc in BASE_VALUES["VC"]:
                        for sc in BASE_VALUES["SC"]:
                            vector = (
                                "CVSS:4.0/"
                                f"AV:{av}/AC:L/AT:N/PR:{pr}/UI:{ui}/"
                                f"VC:{vc}/VI:H/VA:N/SC:{sc}/SI:N/SA:N"
                            )
                            value = base_score(vector)
                            self.assertGreaterEqual(value, 0.0, vector)
                            self.assertLessEqual(value, 10.0, vector)
                            self.assertEqual(value, round(value, 1), vector)


class SeverityBandTests(unittest.TestCase):
    def test_bands(self) -> None:
        cases = {
            0.0: "None",
            0.1: "Low",
            3.9: "Low",
            4.0: "Medium",
            6.9: "Medium",
            7.0: "High",
            8.9: "High",
            9.0: "Critical",
            10.0: "Critical",
        }
        for value, band in cases.items():
            self.assertEqual(severity(value), band, value)

    def test_score_reports_metrics_macro_and_band(self) -> None:
        result = score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
        self.assertEqual(result["macro_vector"], "000200")
        self.assertEqual(result["base_score"], 9.3)
        self.assertEqual(result["severity"], "Critical")
        self.assertEqual(result["metrics"]["AV"], "N")


if __name__ == "__main__":
    unittest.main()
