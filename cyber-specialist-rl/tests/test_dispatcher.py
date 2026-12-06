"""Dispatcher behaviour is driven by the real category registry."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent))

from morales import get_category  # noqa: E402
from pi_harness.dispatcher import (  # noqa: E402
    budget_prefix,
    auth_invariant_rule,
    maybe_compact,
    permute_tools,
    repair_param_dict,
    select_tools,
)

CATALOG = [
    {"name": name}
    for name in (
        "attack_graph",
        "bin_re",
        "compact_context",
        "oob_callback",
        "playwright_dom",
        "pty_tmux",
        "static_cpg",
    )
]


class SelectTests(unittest.TestCase):
    def test_filter_follows_the_registry(self) -> None:
        spec = get_category("bb_web_api")
        selected = select_tools(CATALOG, spec)
        names = [tool["name"] for tool in selected]
        self.assertEqual(set(names), set(spec.allowed_tools))
        self.assertEqual(names, [tool["name"] for tool in CATALOG if tool["name"] in names])
        self.assertNotIn("bin_re", names)

    def test_missing_whitelisted_tool_is_an_error(self) -> None:
        spec = get_category("bb_exploit_pwn")
        with self.assertRaises(ValueError):
            select_tools(CATALOG[:2], spec)


class BudgetTests(unittest.TestCase):
    def test_prefix_matches_the_budget(self) -> None:
        spec = get_category("wb_memory_safety")
        self.assertEqual(budget_prefix(1, spec), "[Action 1/30 | 29 remaining]")
        with self.assertRaises(ValueError):
            budget_prefix(31, spec)

    def test_compaction_triggers_on_step_or_tokens(self) -> None:
        spec = get_category("wb_memory_safety")
        self.assertFalse(maybe_compact(1, 1000, spec))
        self.assertTrue(maybe_compact(28, 1000, spec))
        self.assertTrue(maybe_compact(1, 22_000, spec))

    def test_black_box_budget_is_45(self) -> None:
        spec = get_category("bb_web_api")
        self.assertEqual(spec.action_budget, 45)
        self.assertTrue(maybe_compact(43, 10, spec))


class AuthRuleTests(unittest.TestCase):
    def test_rule_only_where_authorization_matters(self) -> None:
        self.assertIsNotNone(auth_invariant_rule(get_category("wb_auth_logic")))
        self.assertIsNotNone(auth_invariant_rule(get_category("bb_web_api")))
        self.assertIsNone(auth_invariant_rule(get_category("wb_memory_safety")))


class RepairTests(unittest.TestCase):
    def test_nested_arguments_are_unwrapped(self) -> None:
        repaired = repair_param_dict({"arguments": {"path": "src"}}, {"path"})
        self.assertEqual(repaired, {"path": "src"})

    def test_declared_input_field_is_left_alone(self) -> None:
        original = {"input": "literal"}
        self.assertEqual(repair_param_dict(original, {"input"}), original)

    def test_scalar_maps_to_the_single_parameter(self) -> None:
        self.assertEqual(repair_param_dict({"input": "main.c"}, {"path"}), {"path": "main.c"})

    def test_lists_are_repaired_elementwise(self) -> None:
        self.assertEqual(
            repair_param_dict([{"arguments": {"path": "a"}}], {"path"}),
            [{"path": "a"}],
        )


class PermuteTests(unittest.TestCase):
    def test_same_seed_same_order_and_seed_changes_order(self) -> None:
        names = lambda tools: [tool["name"] for tool in tools]
        first = names(permute_tools(CATALOG, seed=7))
        self.assertEqual(first, names(permute_tools(CATALOG, seed=7)))
        self.assertNotEqual(first, names(permute_tools(CATALOG, seed=8)))
        self.assertEqual(sorted(first), sorted(names(CATALOG)))


if __name__ == "__main__":
    unittest.main()
