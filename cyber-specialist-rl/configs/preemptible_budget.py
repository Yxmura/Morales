#!/usr/bin/env python3
"""Budget a preemptible 8x B300 run, including the cost of being preempted.

The launch plan is priced at the spot *cap* rather than the spot *price*. A
Nebius preemptible VM is billed at the dynamic spot rate, and the billing
pricing policy guarantees that rate never exceeds the configured maximum. So
the worst case is known in advance: ``gpu_hours * gpus * price_cap``.

Preemption also costs wall-clock time. Every reclaim throws away the work
since the last checkpoint plus one container restart. With a mean uptime
``u`` (hours), a restart cost ``r`` (hours), and half a checkpoint interval of
expected lost work ``c`` (hours), the fraction of paid time spent training is::

    utilization = u / (u + r + c)

``steps`` is then the number of rollout steps that fit in the usable hours.
Every input is a flag, so the same model prices any provider, region, or GPU
count; the defaults are a reference configuration, not a quote. They are
deliberately conservative: the cap, CPU rate, and restart cost are rounded up,
and the reserve is left unspent.

No network calls, no credentials, no weights. Pure arithmetic.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass

__all__ = ["Plan", "BudgetError", "capacity", "sweep"]

# Worst-case placeholder rates, rounded up. Refresh them from the Nebius price
# list before committing to a run; the model only needs to stay conservative.
DEFAULT_PRICE_CAP_USD_PER_GPU_HOUR = 6.00
DEFAULT_CPU_HOURLY_USD = 2.00


class BudgetError(ValueError):
    """Raised when a plan cannot be priced or is internally inconsistent."""


@dataclass(frozen=True)
class Plan:
    """A priced preemptible run.

    ``gpu_node_hours`` counts hours of the whole 8-GPU node, not GPU-hours.
    """

    budget_usd: float = 3950.00
    gpus: int = 8
    price_cap_usd_per_gpu_hour: float = DEFAULT_PRICE_CAP_USD_PER_GPU_HOUR
    gpu_node_hours: float = 60.0
    cpu_hourly_usd: float = DEFAULT_CPU_HOURLY_USD
    storage_usd: float = 100.00
    api_usd: float = 150.00
    step_minutes: float = 20.0
    checkpoint_steps: int = 2
    resume_minutes: float = 20.0
    mean_uptime_hours: float = 6.0

    def __post_init__(self) -> None:
        for name in (
            "budget_usd",
            "price_cap_usd_per_gpu_hour",
            "gpu_node_hours",
            "cpu_hourly_usd",
            "storage_usd",
            "api_usd",
            "step_minutes",
            "resume_minutes",
            "mean_uptime_hours",
        ):
            value = getattr(self, name)
            if not isinstance(value, (int, float)) or value < 0:
                raise BudgetError(f"{name} must be a non-negative number")
        if self.gpus < 1:
            raise BudgetError("gpus must be at least 1")
        if self.step_minutes <= 0 or self.mean_uptime_hours <= 0:
            raise BudgetError("step_minutes and mean_uptime_hours must be positive")
        if self.checkpoint_steps < 1:
            raise BudgetError("checkpoint_steps must be at least 1")


def gpu_cost(plan: Plan) -> float:
    """Worst-case compute spend at the spot cap."""
    return plan.gpu_node_hours * plan.gpus * plan.price_cap_usd_per_gpu_hour


def cpu_cost(plan: Plan) -> float:
    """Sandbox/rollout host, billed for the same wall-clock window."""
    return plan.gpu_node_hours * plan.cpu_hourly_usd


def total_cost(plan: Plan) -> float:
    """Committed spend. Whatever the budget does not consume is the reserve."""
    return gpu_cost(plan) + cpu_cost(plan) + plan.storage_usd + plan.api_usd


def checkpoint_window_hours(plan: Plan) -> float:
    """Expected work lost per reclaim, in hours, assuming a uniform arrival."""
    return (plan.checkpoint_steps * plan.step_minutes / 2.0) / 60.0


def utilization(plan: Plan) -> float:
    """Fraction of paid node-hours spent training rather than recovering."""
    restart = plan.resume_minutes / 60.0
    lost = checkpoint_window_hours(plan)
    return plan.mean_uptime_hours / (
        plan.mean_uptime_hours + restart + lost
    )


def usable_hours(plan: Plan) -> float:
    return plan.gpu_node_hours * utilization(plan)


def capacity(plan: Plan) -> dict[str, float]:
    """Price the plan and state how many rollout steps fit."""
    cost = total_cost(plan)
    if cost > plan.budget_usd + 1e-9:
        raise BudgetError(
            f"plan costs ${cost:,.0f} against a ${plan.budget_usd:,.0f} budget"
        )
    hours = usable_hours(plan)
    steps = int(hours * 60.0 // plan.step_minutes)
    reclaims = plan.gpu_node_hours / plan.mean_uptime_hours
    return {
        "gpu_cost_usd": round(gpu_cost(plan), 2),
        "cpu_cost_usd": round(cpu_cost(plan), 2),
        "total_usd": round(cost, 2),
        "budget_usd": round(plan.budget_usd, 2),
        "headroom_usd": round(plan.budget_usd - cost, 2),
        "headroom_pct": round(100.0 * (plan.budget_usd - cost) / plan.budget_usd, 1),
        "gpu_node_hours": round(plan.gpu_node_hours, 2),
        "gpu_hours": round(plan.gpu_node_hours * plan.gpus, 2),
        "utilization": round(utilization(plan), 4),
        "usable_hours": round(hours, 2),
        "expected_reclaims": round(reclaims, 2),
        "checkpoint_window_minutes": round(checkpoint_window_hours(plan) * 60.0, 1),
        "steps": steps,
    }


def sweep(
    plan: Plan, step_minutes: tuple[float, ...]
) -> list[dict[str, float]]:
    """Capacity at several measured step times."""
    rows = []
    for minutes in step_minutes:
        variant = Plan(**{**asdict(plan), "step_minutes": float(minutes)})
        row = capacity(variant)
        row["step_minutes"] = float(minutes)
        rows.append(row)
    return rows


def _table(plan: Plan) -> str:
    row = capacity(plan)
    lines = [
        "Preemptible B300 plan",
        f"  budget                ${row['budget_usd']:>10,.0f}",
        f"  GPU (worst case)      ${row['gpu_cost_usd']:>10,.2f}"
        f"   {row['gpu_hours']:.0f} GPU-hours at ${plan.price_cap_usd_per_gpu_hour:.2f} cap",
        f"  CPU host              ${row['cpu_cost_usd']:>10,.2f}"
        f"   {plan.gpu_node_hours:.0f} h at ${plan.cpu_hourly_usd:.2f}/h",
        f"  Storage               ${plan.storage_usd:>10,.2f}",
        f"  API and egress        ${plan.api_usd:>10,.2f}",
        f"  committed             ${row['total_usd']:>10,.2f}",
        f"  reserve (unspent)     ${row['headroom_usd']:>10,.2f}"
        f"   {row['headroom_pct']:.0f}% of budget",
        "",
        f"  reclaims (expected)    {row['expected_reclaims']:.1f}"
        f"   mean uptime {plan.mean_uptime_hours:.1f} h",
        f"  lost per reclaim       {row['checkpoint_window_minutes']:.0f} min"
        f" + {plan.resume_minutes:.0f} min restart",
        f"  utilization            {row['utilization'] * 100:.1f}%"
        f"   {row['usable_hours']:.1f} training hours",
        f"  steps at {plan.step_minutes:.0f} min    {row['steps']}",
        "",
        "  step time -> steps",
    ]
    for minutes in (10, 20, 30, 40, 60):
        variant = Plan(**{**asdict(plan), "step_minutes": float(minutes)})
        lines.append(f"    {minutes:>3.0f} min            {capacity(variant)['steps']}")
    return "\n".join(lines)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--budget", type=float, default=3950.00, help="USD, all in")
    parser.add_argument("--gpus", type=int, default=8)
    parser.add_argument(
        "--price-cap",
        type=float,
        default=DEFAULT_PRICE_CAP_USD_PER_GPU_HOUR,
        help="spot cap in USD per GPU-hour",
    )
    parser.add_argument("--node-hours", type=float, default=60.0)
    parser.add_argument("--cpu-hourly", type=float, default=DEFAULT_CPU_HOURLY_USD)
    parser.add_argument("--storage", type=float, default=100.00)
    parser.add_argument("--api", type=float, default=150.00)
    parser.add_argument("--step-minutes", type=float, default=20.0)
    parser.add_argument("--checkpoint-steps", type=int, default=2)
    parser.add_argument("--resume-minutes", type=float, default=20.0)
    parser.add_argument("--mean-uptime-hours", type=float, default=6.0)
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument(
        "--require-steps",
        type=int,
        default=None,
        help="exit 1 unless at least this many steps fit",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    plan = Plan(
        budget_usd=args.budget,
        gpus=args.gpus,
        price_cap_usd_per_gpu_hour=args.price_cap,
        gpu_node_hours=args.node_hours,
        cpu_hourly_usd=args.cpu_hourly,
        storage_usd=args.storage,
        api_usd=args.api,
        step_minutes=args.step_minutes,
        checkpoint_steps=args.checkpoint_steps,
        resume_minutes=args.resume_minutes,
        mean_uptime_hours=args.mean_uptime_hours,
    )
    try:
        row = capacity(plan)
    except BudgetError as exc:
        print(f"budget model: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(row, indent=2, sort_keys=True))
    else:
        print(_table(plan))

    if args.require_steps is not None and row["steps"] < args.require_steps:
        print(
            f"budget model: {row['steps']} steps fit, {args.require_steps} required",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
