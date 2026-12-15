"""Preemptible budget model: arithmetic, monotonicity, and CLI contract."""

import json
import subprocess
import sys
import unittest
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from configs.preemptible_budget import (
    BudgetError,
    Plan,
    capacity,
    checkpoint_window_hours,
    gpu_cost,
    sweep,
    utilization,
)


class PlanTests(unittest.TestCase):
    def test_default_plan_fits_budget_and_covers_target(self) -> None:
        row = capacity(Plan())
        self.assertLessEqual(row["gross_usd"], Plan().budget_usd)
        self.assertGreaterEqual(row["steps"], 80)
        # Dec 15 live rates: $190 storage, $6.00 cap grosses $3,801.06.
        self.assertEqual(row["gross_usd"], 3801.06)
        self.assertEqual(row["gross_cap_usd"], 3801.06)
        self.assertEqual(row["headroom_usd"], 148.94)

    def test_live_average_prices_the_expected_run(self) -> None:
        row = capacity(Plan())
        self.assertEqual(row["live_avg_price_usd_per_gpu_hour"], 4.61)
        self.assertEqual(row["gpu_cost_avg_usd"], 1327.68)
        self.assertEqual(row["gross_avg_usd"], 3146.17)
        self.assertLess(row["gross_avg_usd"], row["gross_cap_usd"])

    def test_gpu_cost_is_the_worst_case_cap_not_the_spot_price(self) -> None:
        plan = Plan(gpu_node_hours=36.0, gpus=8, price_cap_usd_per_gpu_hour=6.0)
        self.assertEqual(gpu_cost(plan), 1728.0)

    def test_longer_steps_fit_fewer_steps(self) -> None:
        rows = sweep(Plan(), (20, 25, 40))
        self.assertGreater(rows[0]["steps"], rows[1]["steps"])
        self.assertGreater(rows[1]["steps"], rows[2]["steps"])

    def test_long_mean_uptime_approaches_full_utilization(self) -> None:
        plan = Plan(mean_uptime_hours=100000.0)
        self.assertAlmostEqual(utilization(plan), 1.0, places=4)
        self.assertGreaterEqual(capacity(plan)["steps"], 107)

    def test_checkpoint_interval_trades_wall_clock_for_restart_safety(self) -> None:
        fast = Plan(checkpoint_steps=1)
        slow = Plan(checkpoint_steps=10)
        self.assertEqual(checkpoint_window_hours(fast) * 60.0, 10.0)
        self.assertEqual(checkpoint_window_hours(slow) * 60.0, 100.0)
        self.assertGreater(utilization(fast), utilization(slow))
        self.assertGreater(capacity(fast)["steps"], capacity(slow)["steps"])

    def test_resume_cost_reduces_utilization(self) -> None:
        self.assertGreater(
            utilization(Plan(resume_minutes=1.0)),
            utilization(Plan(resume_minutes=60.0)),
        )

    def test_over_budget_plan_is_rejected(self) -> None:
        with self.assertRaises(BudgetError):
            capacity(Plan(budget_usd=100.0))

    def test_invalid_inputs_are_rejected(self) -> None:
        with self.assertRaises(BudgetError):
            Plan(gpus=0)
        with self.assertRaises(BudgetError):
            Plan(step_minutes=0.0)
        with self.assertRaises(BudgetError):
            Plan(checkpoint_steps=0)
        with self.assertRaises(BudgetError):
            Plan(mean_uptime_hours=-1.0)


class CliTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(ROOT / "configs" / "preemptible_budget.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_json_output_is_stable(self) -> None:
        result = self._run("--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        for key in (
            "gpu_cost_usd",
            "gross_usd",
            "utilization",
            "usable_hours",
            "expected_reclaims",
            "steps",
            "headroom_usd",
        ):
            self.assertIn(key, payload)
        self.assertEqual(payload["budget_usd"], Plan().budget_usd)

    def test_require_steps_sets_the_exit_code(self) -> None:
        feasible = self._run("--step-minutes", "20", "--require-steps", "80")
        self.assertEqual(feasible.returncode, 0, feasible.stderr)
        infeasible = self._run("--step-minutes", "60", "--require-steps", "80")
        self.assertEqual(infeasible.returncode, 1)
        self.assertIn("31 steps fit", infeasible.stderr)

    def test_over_budget_exits_two(self) -> None:
        result = self._run("--budget", "10", "--json")
        self.assertEqual(result.returncode, 2)
        self.assertIn("budget model:", result.stderr)

    def test_round_trip_dataclass_through_sweep(self) -> None:
        base = Plan(step_minutes=15.0)
        row = sweep(base, (15.0,))[0]
        self.assertEqual(row["steps"], capacity(base)["steps"])
        rebuilt = Plan(**asdict(base))
        self.assertEqual(rebuilt, base)


if __name__ == "__main__":
    unittest.main()
