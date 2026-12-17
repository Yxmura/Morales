#!/usr/bin/env python3
"""Price a preemptible 8x B300 run, including preemption and tax.

Four compute prices are tracked because the run can be billed at any of them:
the live spot rate (what the market asks today), the bid *cap* enforced by the
billing policy, the seven-day average (what the month costs), and the on-demand
rate (what a preempted run falls back to when spot capacity is gone). The
headline ``gross_usd`` is the on-demand ceiling: it is the number the ask has to
cover, because the cap only binds while the bid wins.

Costs are then compounded the way an invoice arrives: direct line items, a
debugging/preemption buffer on the subtotal, then VAT and an FX allowance.

Preemption also costs wall clock. Every reclaim throws away the work since the
last checkpoint plus one restart. With mean uptime ``u`` (hours), restart
``r``, and half a checkpoint interval ``c``, the training fraction is::

    utilization = u / (u + r + c)

The default uptime is the length of the run: the plan's window assumes the
spot holds. Pass ``--mean-uptime-hours 6`` to price a flaky window, where the
same 36 hours no longer fit 80 steps.

Every input is a flag, so the model prices any provider, region, or GPU count.
No network calls, no credentials, no weights. Pure arithmetic.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass

__all__ = ["Plan", "BudgetError", "capacity", "sweep"]


class BudgetError(ValueError):
    """Raised when a plan cannot be priced or is internally inconsistent."""


@dataclass(frozen=True)
class Plan:
    """A priced preemptible run.

    ``gpu_node_hours`` counts hours of the whole node, not GPU-hours.
    """

    budget_usd: float = 6000.00
    gpus: int = 8
    # Bid ceiling enforced by the Nebius spot pricing policy. It sits below the
    # seven-day average, so allocation, not price, is the binding risk.
    price_cap_usd_per_gpu_hour: float = 7.50
    live_spot_price_usd_per_gpu_hour: float = 6.05
    live_avg_price_usd_per_gpu_hour: float = 7.62
    on_demand_price_usd_per_gpu_hour: float = 9.50
    gpu_node_hours: float = 36.0
    # Nebius bills the node's local NVMe inside the GPU line. The field stays so
    # a provider that itemises it separately can be priced without code changes.
    nvme_usd: float = 0.00
    cpu_hours: float = 60.0
    cpu_hourly_usd: float = 2.112
    storage_usd: float = 190.00
    api_usd: float = 175.00
    buffer_pct: float = 30.0
    vat_pct: float = 21.0
    fx_pct: float = 4.0
    step_minutes: float = 20.0
    checkpoint_steps: int = 10
    resume_minutes: float = 20.0
    mean_uptime_hours: float = 36.0

    def __post_init__(self) -> None:
        for name in (
            "budget_usd",
            "price_cap_usd_per_gpu_hour",
            "live_spot_price_usd_per_gpu_hour",
            "live_avg_price_usd_per_gpu_hour",
            "on_demand_price_usd_per_gpu_hour",
            "gpu_node_hours",
            "nvme_usd",
            "cpu_hours",
            "cpu_hourly_usd",
            "storage_usd",
            "api_usd",
            "buffer_pct",
            "vat_pct",
            "fx_pct",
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
        if self.vat_pct < 0 or self.fx_pct < 0:
            raise BudgetError("VAT and FX cannot be negative")


def gpu_cost(plan: Plan) -> float:
    """Worst-case compute spend at the spot cap."""
    return plan.gpu_node_hours * plan.gpus * plan.price_cap_usd_per_gpu_hour


def cpu_cost(plan: Plan) -> float:
    """Sandbox/rollout host, billed for its own wall-clock window."""
    return plan.cpu_hours * plan.cpu_hourly_usd


def direct_cost(plan: Plan) -> float:
    """Line items before buffer, VAT, and FX."""
    return gpu_cost(plan) + plan.nvme_usd + cpu_cost(plan) + plan.storage_usd + plan.api_usd


def gpu_cost_at(plan: Plan, price: float) -> float:
    """Compute spend when every GPU-hour bills at ``price``."""
    return plan.gpu_node_hours * plan.gpus * price


def gpu_cost_spot(plan: Plan) -> float:
    """Compute spend at the live spot rate."""
    return gpu_cost_at(plan, plan.live_spot_price_usd_per_gpu_hour)


def gpu_cost_avg(plan: Plan) -> float:
    """Compute spend at the live seven-day average spot rate."""
    return gpu_cost_at(plan, plan.live_avg_price_usd_per_gpu_hour)


def gpu_cost_ondemand(plan: Plan) -> float:
    """Compute spend at the on-demand fallback rate: the ceiling."""
    return gpu_cost_at(plan, plan.on_demand_price_usd_per_gpu_hour)


def gross_cost_at_gpu_price(plan: Plan, gpu_price: float) -> float:
    """Invoice total if compute were billed at ``gpu_price`` per GPU-hour."""
    direct = (
        plan.gpu_node_hours * plan.gpus * gpu_price
        + plan.nvme_usd
        + cpu_cost(plan)
        + plan.storage_usd
        + plan.api_usd
    )
    return (
        direct
        * (1.0 + plan.buffer_pct / 100.0)
        * (1.0 + plan.vat_pct / 100.0)
        * (1.0 + plan.fx_pct / 100.0)
    )


def buffered_cost(plan: Plan) -> float:
    """Direct cost plus the debugging/preemption buffer."""
    return direct_cost(plan) * (1.0 + plan.buffer_pct / 100.0)


def gross_cost(plan: Plan) -> float:
    """What the invoice says: buffered subtotal, VAT, and FX."""
    return (
        buffered_cost(plan)
        * (1.0 + plan.vat_pct / 100.0)
        * (1.0 + plan.fx_pct / 100.0)
    )


def checkpoint_window_hours(plan: Plan) -> float:
    """Expected work lost per reclaim, assuming a uniform arrival."""
    return (plan.checkpoint_steps * plan.step_minutes / 2.0) / 60.0


def utilization(plan: Plan) -> float:
    """Fraction of paid node-hours spent training rather than recovering."""
    restart = plan.resume_minutes / 60.0
    lost = checkpoint_window_hours(plan)
    return plan.mean_uptime_hours / (plan.mean_uptime_hours + restart + lost)


def usable_hours(plan: Plan) -> float:
    return plan.gpu_node_hours * utilization(plan)


def capacity(plan: Plan) -> dict[str, float]:
    """Price the plan and state how many rollout steps fit.

    ``gross_usd`` is the on-demand ceiling, so a funded plan survives losing
    every spot bid. The bid-cap, seven-day-average and live-spot cases are
    reported alongside it.
    """
    gross_cap = gross_cost(plan)
    gross_ondemand = gross_cost_at_gpu_price(plan, plan.on_demand_price_usd_per_gpu_hour)
    if gross_ondemand > plan.budget_usd + 1e-9:
        raise BudgetError(
            f"plan invoices ${gross_ondemand:,.0f} at the on-demand ceiling against "
            f"a ${plan.budget_usd:,.0f} budget"
        )
    hours = usable_hours(plan)
    gross_spot = gross_cost_at_gpu_price(plan, plan.live_spot_price_usd_per_gpu_hour)
    gross_avg = gross_cost_at_gpu_price(plan, plan.live_avg_price_usd_per_gpu_hour)
    return {
        "gpu_cost_usd": round(gpu_cost(plan), 2),
        "gpu_cost_spot_usd": round(gpu_cost_spot(plan), 2),
        "gpu_cost_avg_usd": round(gpu_cost_avg(plan), 2),
        "gpu_cost_ondemand_usd": round(gpu_cost_ondemand(plan), 2),
        "gross_spot_usd": round(gross_spot, 2),
        "gross_cap_usd": round(gross_cap, 2),
        "gross_avg_usd": round(gross_avg, 2),
        "gross_ondemand_usd": round(gross_ondemand, 2),
        "live_spot_price_usd_per_gpu_hour": round(
            plan.live_spot_price_usd_per_gpu_hour, 2
        ),
        "live_avg_price_usd_per_gpu_hour": round(
            plan.live_avg_price_usd_per_gpu_hour, 2
        ),
        "on_demand_price_usd_per_gpu_hour": round(
            plan.on_demand_price_usd_per_gpu_hour, 2
        ),
        "price_cap_usd_per_gpu_hour": round(plan.price_cap_usd_per_gpu_hour, 2),
        "nvme_cost_usd": round(plan.nvme_usd, 2),
        "cpu_cost_usd": round(cpu_cost(plan), 2),
        "storage_cost_usd": round(plan.storage_usd, 2),
        "api_cost_usd": round(plan.api_usd, 2),
        "direct_usd": round(direct_cost(plan), 2),
        "buffered_usd": round(buffered_cost(plan), 2),
        "gross_usd": round(gross_ondemand, 2),
        "budget_usd": round(plan.budget_usd, 2),
        "headroom_usd": round(plan.budget_usd - gross_ondemand, 2),
        "headroom_pct": round(
            100.0 * (plan.budget_usd - gross_ondemand) / plan.budget_usd, 1
        ),
        "gpu_node_hours": round(plan.gpu_node_hours, 2),
        "gpu_hours": round(plan.gpu_node_hours * plan.gpus, 2),
        "utilization": round(utilization(plan), 4),
        "usable_hours": round(hours, 2),
        "expected_reclaims": round(plan.gpu_node_hours / plan.mean_uptime_hours, 2),
        "checkpoint_window_minutes": round(checkpoint_window_hours(plan) * 60.0, 1),
        "steps": int(hours * 60.0 // plan.step_minutes),
    }


def sweep(plan: Plan, step_minutes: tuple[float, ...]) -> list[dict[str, float]]:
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
        f"  budget                ${row['budget_usd']:>10,.2f}",
        f"  compute window        {row['gpu_hours']:>10.0f} GPU-hours"
        f"   {plan.gpu_node_hours:.0f} node-hours x {plan.gpus} GPUs",
        f"  GPU (live spot)       ${row['gpu_cost_spot_usd']:>10,.2f}"
        f"   at ${plan.live_spot_price_usd_per_gpu_hour:.2f}/GPU-hour",
        f"  GPU (bid cap)         ${row['gpu_cost_usd']:>10,.2f}"
        f"   at ${plan.price_cap_usd_per_gpu_hour:.2f}/GPU-hour",
        f"  GPU (7d avg)          ${row['gpu_cost_avg_usd']:>10,.2f}"
        f"   at ${plan.live_avg_price_usd_per_gpu_hour:.2f}/GPU-hour",
        f"  GPU (on-demand)       ${row['gpu_cost_ondemand_usd']:>10,.2f}"
        f"   at ${plan.on_demand_price_usd_per_gpu_hour:.2f}/GPU-hour",
        f"  local NVMe            ${row['nvme_cost_usd']:>10,.2f}",
        f"  CPU host              ${row['cpu_cost_usd']:>10,.2f}"
        f"   {plan.cpu_hours:.0f} h at ${plan.cpu_hourly_usd:.3f}/h",
        f"  storage               ${row['storage_cost_usd']:>10,.2f}",
        f"  API and egress        ${row['api_cost_usd']:>10,.2f}",
        f"  direct                ${row['direct_usd']:>10,.2f}",
        f"  +{plan.buffer_pct:.0f}% buffer            ${row['buffered_usd']:>10,.2f}",
        f"  +{plan.vat_pct:.0f}% VAT, +{plan.fx_pct:.0f}% FX     x"
        f"{(1.0 + plan.vat_pct / 100.0) * (1.0 + plan.fx_pct / 100.0):.4f}",
        f"  total, live spot      ${row['gross_spot_usd']:>10,.2f}",
        f"  total, bid cap        ${row['gross_cap_usd']:>10,.2f}",
        f"  total, 7d avg         ${row['gross_avg_usd']:>10,.2f}",
        f"  total, on-demand      ${row['gross_usd']:>10,.2f}"
        f"   ceiling the ask must cover",
        f"  headroom              ${row['headroom_usd']:>10,.2f}"
        f"   {row['headroom_pct']:.0f}% of budget",
        "",
        f"  reclaims (expected)    {row['expected_reclaims']:.1f}"
        f"   mean uptime {plan.mean_uptime_hours:.0f} h",
        f"  lost per reclaim       {row['checkpoint_window_minutes']:.0f} min"
        f" + {plan.resume_minutes:.0f} min restart",
        f"  utilization            {row['utilization'] * 100:.1f}%"
        f"   {row['usable_hours']:.1f} training hours",
        f"  steps at {plan.step_minutes:.0f} min    {row['steps']}",
        "",
        "  step time -> steps",
    ]
    for minutes in (20, 25, 30, 40):
        variant = Plan(**{**asdict(plan), "step_minutes": float(minutes)})
        lines.append(f"    {minutes:>3.0f} min            {capacity(variant)['steps']}")
    lines.append("")
    lines.append("  uptime -> steps at the configured step time")
    for uptime in (6, 12, 36):
        variant = Plan(**{**asdict(plan), "mean_uptime_hours": float(uptime)})
        lines.append(f"    {uptime:>3.0f} h             {capacity(variant)['steps']}")
    return "\n".join(lines)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--budget", type=float, default=6000.00, help="USD, all in")
    parser.add_argument("--gpus", type=int, default=8)
    parser.add_argument(
        "--price-cap",
        type=float,
        default=7.50,
        help="spot bid ceiling in USD per GPU-hour enforced by the billing policy",
    )
    parser.add_argument(
        "--spot-price",
        type=float,
        default=6.05,
        help="live spot USD per GPU-hour",
    )
    parser.add_argument(
        "--live-avg-price",
        type=float,
        default=7.62,
        help="live 7-day average spot USD per GPU-hour",
    )
    parser.add_argument(
        "--on-demand-price",
        type=float,
        default=9.50,
        help="on-demand fallback USD per GPU-hour (worst case)",
    )
    parser.add_argument("--node-hours", type=float, default=36.0)
    parser.add_argument("--nvme", type=float, default=0.00)
    parser.add_argument("--cpu-hours", type=float, default=60.0)
    parser.add_argument("--cpu-hourly", type=float, default=2.112)
    parser.add_argument("--storage", type=float, default=190.00)
    parser.add_argument("--api", type=float, default=175.00)
    parser.add_argument("--buffer-pct", type=float, default=30.0)
    parser.add_argument("--vat-pct", type=float, default=21.0)
    parser.add_argument("--fx-pct", type=float, default=4.0)
    parser.add_argument("--step-minutes", type=float, default=20.0)
    parser.add_argument("--checkpoint-steps", type=int, default=10)
    parser.add_argument("--resume-minutes", type=float, default=20.0)
    parser.add_argument("--mean-uptime-hours", type=float, default=36.0)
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
        live_spot_price_usd_per_gpu_hour=args.spot_price,
        live_avg_price_usd_per_gpu_hour=args.live_avg_price,
        on_demand_price_usd_per_gpu_hour=args.on_demand_price,
        gpu_node_hours=args.node_hours,
        nvme_usd=args.nvme,
        cpu_hours=args.cpu_hours,
        cpu_hourly_usd=args.cpu_hourly,
        storage_usd=args.storage,
        api_usd=args.api,
        buffer_pct=args.buffer_pct,
        vat_pct=args.vat_pct,
        fx_pct=args.fx_pct,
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
