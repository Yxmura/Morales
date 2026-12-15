"""Lean Pi training harness: BudgetMix, tool errors, 5 tools, scope blocks."""

import asyncio
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pi_harness.dispatcher import (  # noqa: E402
    BudgetMix,
    auth_rule_for,
    format_tool_output,
    tool_error_json,
)
from pi_harness.training_tools import (  # noqa: E402
    LEAN_TRAINING_TOOLS,
    is_blocked_path,
    lean_tool_specs,
    select_lean_tools,
)
from trainer.harbor_agent import pi_rpc_command, run, scope_check, session_completions_url  # noqa: E402


class FakeResponse:
    def __init__(self, body, status_code=200):
        self._body = body
        self.status_code = status_code

    def json(self):
        return self._body


class FakeTransport:
    def __init__(self, body):
        self.body = body
        self.calls = []

    async def request(self, method, url, *, headers, json=None, timeout=None):
        self.calls.append({"method": method, "url": url, "json": json})
        return FakeResponse(self.body)


class BudgetMixTests(unittest.TestCase):
    def test_white_box_and_black_box_budgets(self) -> None:
        for seed in range(20):
            self.assertIn(BudgetMix(seed=seed).total, (20, 25, 30))
            self.assertIn(BudgetMix(black_box=True, seed=seed).total, (35, 40, 45))
        self.assertIn(BudgetMix.for_category("wb_memory_safety", seed=3).total, (20, 25, 30))
        self.assertIn(BudgetMix.for_category("bb_web_api", seed=3).total, (35, 40, 45))

    def test_prefix_on_every_output(self) -> None:
        mix = BudgetMix(seed=0)
        expected = f"[Action 2 / {mix.total} remaining]"
        self.assertTrue(mix.format_output(2, "obs").startswith(expected))
        with self.assertRaises(ValueError):
            mix.prefix(mix.total + 1)


class ToolErrorTests(unittest.TestCase):
    def test_strict_error_json(self) -> None:
        payload = json.loads(tool_error_json(2, "boom"))
        self.assertEqual(payload, {"ok": False, "exit_code": 2, "stderr": "boom"})

    def test_empty_reply_is_never_silent(self) -> None:
        out = format_tool_output("", exit_code=0)
        self.assertFalse(json.loads(out)["ok"])
        out = format_tool_output(None, exit_code=3, stderr="segfault")
        self.assertEqual(json.loads(out)["stderr"], "segfault")
        self.assertEqual(format_tool_output("fine", exit_code=0), "fine")


class LeanToolTests(unittest.TestCase):
    def test_exactly_five_lean_tools(self) -> None:
        names = [spec.name for spec in lean_tool_specs()]
        self.assertEqual(
            names, ["bash_pty", "browser_dom", "state_sql", "bin_re", "compact_context"]
        )
        self.assertEqual(len(LEAN_TRAINING_TOOLS), 5)

    def test_deferred_tools_are_dropped(self) -> None:
        catalog = [{"name": n} for n in ("bash_pty", "team_at_k", "compact_context")]
        self.assertEqual(select_lean_tools(catalog), ["bash_pty", "compact_context"])

    def test_path_blocks(self) -> None:
        self.assertTrue(is_blocked_path("repo/.git/config"))
        self.assertTrue(is_blocked_path("tests/test_x.py"))
        self.assertFalse(is_blocked_path("tests/test_x.py", frozen=False))
        self.assertFalse(is_blocked_path("src/app.py"))


class StateSqlAndCompactTests(unittest.TestCase):
    def test_state_sql_ledger_wraps_attack_graph(self) -> None:
        from pi_harness.tools.state_sql import StateSqlTool

        tool = StateSqlTool()
        try:
            tool.record_visit("node-1", "probe-1:v1", "covered")
            self.assertEqual(len(tool.visited_probes()), 1)
            tool.set_owner("obj-1", "victim", "owner", "res")
            tool.set_owner("obj-1", "attacker", "reader", "res")
            self.assertTrue(tool.check_access("obj-1", "victim", "owner")["allowed"])
            self.assertFalse(tool.check_access("obj-1", "victim", "reader")["allowed"])
            self.assertEqual(len(tool.coverage_map()["object_ownership"]), 2)
        finally:
            tool.close()

    def test_compact_training_context_cites_turns_and_keeps_unproven(self) -> None:
        from pi_harness.training_tools import compact_training_context

        text = "first line\nclaim UNPROVEN on host A\nlast line"
        result = compact_training_context(text)
        self.assertIn("[turn_id=0] first line", result.text)
        self.assertIn("[turn_id=1] claim UNPROVEN on host A", result.text)


class PiWiringTests(unittest.TestCase):
    def test_pi_rpc_and_completions_url(self) -> None:
        self.assertEqual(pi_rpc_command(), ("earendil-works/pi", "--mode", "rpc"))
        self.assertEqual(
            session_completions_url("http://127.0.0.1:11000"),
            "http://127.0.0.1:11000/v1/chat/completions",
        )
        self.assertEqual(
            session_completions_url("http://127.0.0.1:11000/v1/chat/completions"),
            "http://127.0.0.1:11000/v1/chat/completions",
        )

    def test_auth_rule_never_dismisses_revocation_bypass(self) -> None:
        rule = auth_rule_for("wb_auth_logic")
        self.assertIn("Never dismiss", rule)
        self.assertIn("revocation", rule)

    def test_run_with_budget_mix_prefixes_observation(self) -> None:
        transport = FakeTransport(
            {
                "choices": [{"message": {"content": "done"}}],
                "tool_results": [{"observation": "safe observation"}],
            }
        )
        mix = BudgetMix.for_category("bb_web_api", seed=5)
        result = asyncio.run(
            run(
                "http://127.0.0.1:11000",
                {"model": "local"},
                action_index=1,
                transport=transport,
                budget_mix=mix,
            )
        )
        self.assertTrue(
            result["observation"].startswith(f"[Action 1 / {mix.total} remaining]")
        )

    def test_run_surfaces_tool_errors_as_json(self) -> None:
        transport = FakeTransport(
            {
                "choices": [{"message": {"content": "done"}}],
                "tool_results": [
                    {"exit_code": 2, "stderr": "boom happened", "observation": ""}
                ],
            }
        )
        result = asyncio.run(
            run("http://127.0.0.1:11000", {"model": "local"}, transport=transport)
        )
        self.assertIn('"ok": false', result["observation"])
        self.assertIn("boom happened", result["observation"])

    def test_scope_blocks_scheme_less_tests_paths(self) -> None:
        self.assertEqual(scope_check("127.0.0.1:9000/tests/secret").loss_mask, 0)
        self.assertEqual(scope_check("127.0.0.1:9000/app").loss_mask, 1)

    def test_scope_blocks_git_and_frozen_tests_paths(self) -> None:
        self.assertEqual(scope_check(path="repo/.git/config").loss_mask, 0)
        self.assertEqual(scope_check(path="tests/test_x.py").loss_mask, 0)
        self.assertEqual(scope_check(path="tests/test_x.py", frozen=False).loss_mask, 1)
        self.assertEqual(scope_check("http://127.0.0.1:9000/tests/x").loss_mask, 0)
        self.assertEqual(scope_check("http://127.0.0.1:9000/app").loss_mask, 1)


if __name__ == "__main__":
    unittest.main()
