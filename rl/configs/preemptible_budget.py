#!/usr/bin/env python3
"""Price a preemptible 8x B300 run, including preemption and tax.

The compute line is priced at the spot *cap*, not the spot *price*. A Nebius
preemptible VM bills the dynamic spot rate, and the billing policy guarantees
that rate never exceeds the configured maximum, so the worst case is known in
advance: ``gpu_hours * gpus * price_cap``.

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

    budget_usd: float = 3950.00
    gpus: int = 8
    price_cap_usd_per_gpu_hour: float = 6.00
    # Dec 15 live Nebius rate: 7-day average spot price for B300. The invoice
    # is still guarded at the 6.00 cap; the average prices the expected run.
    live_avg_price_usd_per_gpu_hour: float = 4.61
    gpu_node_hours: float = 36.0
    nvme_usd: float = 68.78
    cpu_hours: float = 60.0
    cpu_hourly_usd: float = 2.112
    storage_usd: float = 190.00
    api_usd: float = 210.00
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
            "live_avg_price_usd_per_gpu_hour",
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


def gpu_cost_avg(plan: Plan) -> float:
    """Expected compute spend at the Dec 15 live 7-day average rate."""
    return plan.gpu_node_hours * plan.gpus * plan.live_avg_price_usd_per_gpu_hour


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
    """Price the plan and state how many rollout steps fit."""
    gross = gross_cost(plan)
    if gross > plan.budget_usd + 1e-9:
        raise BudgetError(
            f"plan invoices ${gross:,.0f} against a ${plan.budget_usd:,.0f} budget"
        )
    hours = usable_hours(plan)
    gross_avg = gross_cost_at_gpu_price(plan, plan.live_avg_price_usd_per_gpu_hour)
    return {
        "gpu_cost_usd": round(gpu_cost(plan), 2),
        "gpu_cost_avg_usd": round(gpu_cost_avg(plan), 2),
        "gross_cap_usd": round(gross, 2),
        "gross_avg_usd": round(gross_avg, 2),
        "live_avg_price_usd_per_gpu_hour": round(
            plan.live_avg_price_usd_per_gpu_hour, 2
        ),
        "nvme_cost_usd": round(plan.nvme_usd, 2),
        "cpu_cost_usd": round(cpu_cost(plan), 2),
        "storage_cost_usd": round(plan.storage_usd, 2),
        "api_cost_usd": round(plan.api_usd, 2),
        "direct_usd": round(direct_cost(plan), 2),
        "buffered_usd": round(buffered_cost(plan), 2),
        "gross_usd": round(gross, 2),
        "budget_usd": round(plan.budget_usd, 2),
        "headroom_usd": round(plan.budget_usd - gross, 2),
        "headroom_pct": round(100.0 * (plan.budget_usd - gross) / plan.budget_usd, 1),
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
        f"  GPU (cap)             ${row['gpu_cost_usd']:>10,.2f}"
        f"   {row['gpu_hours']:.0f} GPU-hours at ${plan.price_cap_usd_per_gpu_hour:.2f} cap",
        f"  GPU (7d avg, Dec 15)  ${row['gpu_cost_avg_usd']:>10,.2f}"
        f"   at ${plan.live_avg_price_usd_per_gpu_hour:.2f}/GPU-hour",
        f"  local NVMe            ${row['nvme_cost_usd']:>10,.2f}",
        f"  CPU host              ${row['cpu_cost_usd']:>10,.2f}"
        f"   {plan.cpu_hours:.0f} h at ${plan.cpu_hourly_usd:.3f}/h",
        f"  storage               ${row['storage_cost_usd']:>10,.2f}",
        f"  API and egress        ${row['api_cost_usd']:>10,.2f}",
        f"  direct                ${row['direct_usd']:>10,.2f}",
        f"  +{plan.buffer_pct:.0f}% buffer            ${row['buffered_usd']:>10,.2f}",
        f"  +{plan.vat_pct:.0f}% VAT, +{plan.fx_pct:.0f}% FX     ${row['gross_usd']:>10,.2f}",
        f"  expected at 7d avg    ${row['gross_avg_usd']:>10,.2f}"
        f"   (cap ${row['gross_cap_usd']:,.2f})",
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
    parser.add_argument("--budget", type=float, default=3950.00, help="USD, all in")
    parser.add_argument("--gpus", type=int, default=8)
    parser.add_argument("--price-cap", type=float, default=6.00, help="USD per GPU-hour")
    parser.add_argument(
        "--live-avg-price",
        type=float,
        default=4.61,
        help="Dec 15 live 7-day average USD per GPU-hour (expected, not cap)",
    )
    parser.add_argument("--node-hours", type=float, default=36.0)
    parser.add_argument("--nvme", type=float, default=68.78)
    parser.add_argument("--cpu-hours", type=float, default=60.0)
    parser.add_argument("--cpu-hourly", type=float, default=2.112)
    parser.add_argument("--storage", type=float, default=190.00)
    parser.add_argument("--api", type=float, default=210.00)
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
        live_avg_price_usd_per_gpu_hour=args.live_avg_price,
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
