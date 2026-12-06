"""Authorization categories need dual-account, contradicted-invariant evidence."""

import unittest

from pi_harness.attack_graph import AttackGraph
from pi_harness.auth_evidence import auth_evidence


class AuthEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.graph = AttackGraph()

    def tearDown(self) -> None:
        self.graph.close()

    def test_non_authorization_category_needs_nothing(self) -> None:
        report = auth_evidence("wb_memory_safety", self.graph)
        self.assertFalse(report["required"])
        self.assertTrue(report["ok"])

    def test_authorization_category_without_evidence_fails(self) -> None:
        report = auth_evidence("wb_auth_logic", self.graph)
        self.assertTrue(report["required"])
        self.assertFalse(report["ok"])
        self.assertIn("two accounts", report["reason"])

    def test_single_account_is_not_enough(self) -> None:
        self.graph.set_object_owner("note-1", "alice", "owner", "note")
        report = auth_evidence("bb_web_api", self.graph)
        self.assertFalse(report["ok"])

    def test_dual_accounts_and_a_contradiction_pass(self) -> None:
        self.graph.set_object_owner("note-1", "alice", "owner", "note")
        self.graph.set_object_owner("note-1", "bob", "other", "note")
        self.graph.record_auth_invariant(
            "node-1", "foreign-read", expected="blocked", observed="allowed"
        )
        report = auth_evidence("wb_auth_logic", self.graph)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["dual_account_objects"], ["note-1"])
        self.assertEqual(report["contradicted_invariants"], 1)

    def test_dual_accounts_without_a_contradiction_do_not_pass(self) -> None:
        self.graph.set_object_owner("note-1", "alice", "owner", "note")
        self.graph.set_object_owner("note-1", "bob", "other", "note")
        self.graph.record_auth_invariant(
            "node-1", "foreign-read", expected="blocked", observed="blocked"
        )
        report = auth_evidence("wb_auth_logic", self.graph)
        self.assertFalse(report["ok"])
        self.assertIn("contradicts", report["reason"])


if __name__ == "__main__":
    unittest.main()
