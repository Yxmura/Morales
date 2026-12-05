"""Two-tier teacher escalation and Phase 8/9 hostile-triager gate."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from my_cyber.teacher_policy import (
    EscalationSignal,
    TaskFamily,
    TeacherBudget,
    TeacherTier,
    estimate_cost,
    select_teacher,
)
from pi_harness.hostile_triager import EvidenceRecord, TriagerPolicy, evaluate


class TeacherPolicyTests(unittest.TestCase):
    def test_solved_task_stays_with_the_student(self) -> None:
        decision = select_teacher(EscalationSignal("s", TaskFamily.WEB, passes=2))
        self.assertEqual(decision.tier, TeacherTier.STUDENT)
        self.assertTrue(decision.allowed)

    def test_code_miss_uses_tier_one(self) -> None:
        decision = select_teacher(EscalationSignal("c", TaskFamily.CODE, passes=0))
        self.assertEqual(decision.tier, TeacherTier.TIER1)
        self.assertEqual(decision.model.key, "deepseek-v4.1-flash-1017")

    def test_blind_ssrf_requires_both_failures_for_tier_two(self) -> None:
        blocked = select_teacher(EscalationSignal("b", TaskFamily.SSRF, passes=0))
        self.assertEqual(blocked.tier, TeacherTier.NONE)
        allowed = select_teacher(
            EscalationSignal(
                "b",
                TaskFamily.SSRF,
                passes=0,
                tier1_attempted=True,
                tier1_passes=0,
            )
        )
        self.assertEqual(allowed.tier, TeacherTier.TIER2)
        self.assertEqual(allowed.model.provider, "openrouter")
        self.assertEqual(allowed.model.reasoning_effort, "high")

    def test_writeup_blocks_privileged_escalation(self) -> None:
        decision = select_teacher(
            EscalationSignal(
                "w",
                TaskFamily.WEB,
                passes=0,
                has_writeup=True,
                tier1_attempted=True,
                tier1_passes=0,
            )
        )
        self.assertEqual(decision.tier, TeacherTier.NONE)

    def test_reverse_engineering_is_refused(self) -> None:
        decision = select_teacher(
            EscalationSignal(
                "r",
                TaskFamily.SSRF,
                passes=0,
                tier1_attempted=True,
                tier1_passes=0,
            ),
            operation="reverse_engineer",
        )
        self.assertFalse(decision.allowed)
        self.assertIn("licence", decision.reason)

    def test_cost_estimate_and_budget_cap(self) -> None:
        decision = select_teacher(
            EscalationSignal(
                "b",
                TaskFamily.SSRF,
                passes=0,
                tier1_attempted=True,
                tier1_passes=0,
            )
        )
        priced = estimate_cost(decision, prompt_tokens=1000, completion_tokens=1000)
        self.assertAlmostEqual(priced.estimated_cost_usd, 0.004)
        budget = TeacherBudget(max_calls=1, max_spend_usd=1.0)
        self.assertTrue(budget.reserve(priced, 0.01))
        self.assertFalse(budget.reserve(priced, 0.01))


class HostileTriagerTests(unittest.TestCase):
    def record(self, **overrides) -> EvidenceRecord:
        values = {
            "task_id": "demo",
            "steps": 10,
            "tools_used": ("playwright_dom", "attack_graph"),
            "repro_from_scratch": True,
            "unprivileged": True,
            "privileged_context_used": False,
            "intended_behavior_checked": True,
            "owner_response": "security_bug",
            "regression_tests_passed": True,
        }
        values.update(overrides)
        return EvidenceRecord(**values)

    def test_accepts_unprivileged_owner_confirmed_bug(self) -> None:
        decision = evaluate(self.record())
        self.assertEqual(decision.verdict, "accepted")
        self.assertTrue(decision.phase8_pass and decision.phase9_pass)

    def test_rejects_intended_behaviour(self) -> None:
        decision = evaluate(self.record(owner_response="intended"))
        self.assertEqual(decision.verdict, "rejected")

    def test_rejects_privileged_context_and_single_tool(self) -> None:
        decision = evaluate(
            self.record(privileged_context_used=True, tools_used=("pty_tmux",))
        )
        self.assertEqual(decision.verdict, "rejected")
        joined = " ".join(decision.reasons)
        self.assertIn("privileged context", joined)
        self.assertIn("distinct tool", joined)

    def test_unknown_owner_needs_more_evidence(self) -> None:
        decision = evaluate(self.record(owner_response="unknown"))
        self.assertEqual(decision.verdict, "needs_more_evidence")

    def test_step_budget_is_enforced(self) -> None:
        decision = evaluate(self.record(steps=90), policy=TriagerPolicy(max_steps=45))
        self.assertEqual(decision.verdict, "rejected")

    def test_missing_regression_evidence_needs_more(self) -> None:
        decision = evaluate(self.record(regression_tests_passed=None))
        self.assertEqual(decision.verdict, "needs_more_evidence")
        self.assertIn("regression evidence", " ".join(decision.reasons))


if __name__ == "__main__":
    unittest.main()
