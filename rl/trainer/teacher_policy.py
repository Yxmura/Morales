"""Two-tier teacher escalation policy for SDPO hint generation.

The policy replaces an extra SFT stage with a two-tier escalation:

* Tier 1 - DeepSeek-V4.1-Flash-1214 (MIT, DeepInfra) handles white-box and
  code misses that lack a patch.
* Tier 2 - amazon/ergo-1.0 via OpenRouter (never AWS Bedrock, ToS section 50)
  handles only 0/8 blind web / auth / SSRF / supply-chain tasks that both the
  student and Tier 1 failed.

This module is policy and bookkeeping only. It contains no prompts, no hint
text, no credentials, and performs no network calls. A live caller must inject
its own authenticated client; the policy decides whether and which teacher is
permissible, and a budget guard caps Tier-2 spend.

The Amazon-FMR/Ergo licence (LICENSE.md section 3, 2026-12-01) exempts internal
use, research, and non-MaaS product components, and bars reverse-engineering
the training data. Hint generation never touches training data, so the public
policy models that constraint as a hard refusal of any reverse_engineer
operation.
"""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Mapping

__all__ = [
    "TaskFamily",
    "TeacherTier",
    "TeacherModel",
    "EscalationSignal",
    "TeacherPolicyConfig",
    "TeacherDecision",
    "TeacherBudget",
    "TIER1_MODEL",
    "TIER2_MODEL",
    "select_teacher",
    "estimate_cost",
]


class TaskFamily(str, Enum):
    """Coarse task families used by the escalation policy."""

    WHITE_BOX = "white_box"
    CODE = "code"
    WEB = "web"
    AUTH = "auth"
    SSRF = "ssrf"
    SUPPLY_CHAIN = "supply_chain"
    OTHER = "other"


class TeacherTier(str, Enum):
    """Which model, if any, may supply a privileged hint."""

    STUDENT = "student"
    TIER1 = "tier1"
    TIER2 = "tier2"
    NONE = "none"


@dataclass(frozen=True)
class TeacherModel:
    """A teacher model that may be called for privileged SDPO hints.

    Prices are public list prices in USD per million tokens and are recorded
    here only to make the budget guard auditable.
    """

    key: str
    display_name: str
    provider: str
    license_id: str
    input_usd_per_mtok: float
    output_usd_per_mtok: float
    runtime: str
    reasoning_effort: str | None = None
    max_context_tokens: int = 0
    notes: str = ""

    def cost(self, *, prompt_tokens: int, completion_tokens: int) -> float:
        """Estimate cost in USD for a single call."""
        if prompt_tokens < 0 or completion_tokens < 0:
            raise ValueError("token counts must be non-negative")
        return (
            prompt_tokens / 1_000_000 * self.input_usd_per_mtok
            + completion_tokens / 1_000_000 * self.output_usd_per_mtok
        )


TIER1_MODEL = TeacherModel(
    key="deepseek-v4.1-flash-1214",
    display_name="DeepSeek-V4.1-Flash-1214",
    provider="deepinfra",
    license_id="MIT",
    # Conservative list figures: the provider listing moves, and a budget guard
    # must not under-price the hints. Refresh against the provider before a run.
    input_usd_per_mtok=0.30,
    output_usd_per_mtok=1.20,
    runtime="deepinfra-openai-compatible",
    reasoning_effort=None,
    max_context_tokens=1_048_576,
    notes=(
        "Tier 1: white-box and code misses that lack a patch. The 1214 build "
        "replaces 1017 on long-horizon agentic work (Terminal-Bench and OSWorld "
        "gains, 37/100 on BB Arena); the Stage-0 smoke receipt stays 1017 "
        "because that is the build it ran on."
    ),
)

TIER2_MODEL = TeacherModel(
    key="amazon/ergo-1.0",
    display_name="Amazon Ergo 1.0",
    provider="openrouter",
    license_id="Amazon-FMR-Ergo-1.0 (internal/research exempt; no MaaS resale)",
    input_usd_per_mtok=1.00,
    output_usd_per_mtok=3.00,
    runtime="openrouter-chat-completions",
    reasoning_effort="high",
    max_context_tokens=131_072,
    notes=(
        "Tier 2: 0/8 blind web/auth/SSRF/supply-chain misses that both the "
        "student and Tier 1 failed. Never AWS Bedrock. Never reverse-engineer "
        "training data."
    ),
)

_BEDROCK_PROVIDERS = frozenset({"aws-bedrock", "bedrock", "aws_bedrock"})


@dataclass(frozen=True)
class EscalationSignal:
    """Neutral facts about one failed task that drive escalation.

    All fields are outcomes or identifiers; the record never carries prompt
    text, tool output, patches, or exploit material.
    """

    task_id: str
    family: TaskFamily
    passes: int
    attempts: int = 8
    has_writeup: bool = False
    tier1_attempted: bool = False
    tier1_passes: int | None = None
    student_model: str = "deepseek-v4-flash-0731"

    def validate(self) -> None:
        if not self.task_id or any(c in self.task_id for c in "/\\\x00"):
            raise ValueError("task_id must be a simple identifier")
        if self.attempts <= 0:
            raise ValueError("attempts must be positive")
        if not 0 <= self.passes <= self.attempts:
            raise ValueError("passes must be within [0, attempts]")
        if self.tier1_passes is not None and not 0 <= self.tier1_passes <= self.attempts:
            raise ValueError("tier1_passes must be within [0, attempts]")


@dataclass(frozen=True)
class TeacherPolicyConfig:
    """Thresholds for the two-tier escalation policy.

    Defaults encode the design gates. They are not secret, but a caller may
    tighten them; loosening them is a deliberate, auditable change.
    """

    require_zero_passes: bool = True
    require_no_writeup_for_tier2: bool = True
    require_tier1_failure_for_tier2: bool = True
    require_full_attempts_for_tier2: bool = True
    tier1_families: tuple[TaskFamily, ...] = (
        TaskFamily.WHITE_BOX,
        TaskFamily.CODE,
    )
    tier2_families: tuple[TaskFamily, ...] = (
        TaskFamily.WEB,
        TaskFamily.AUTH,
        TaskFamily.SSRF,
        TaskFamily.SUPPLY_CHAIN,
    )
    forbidden_providers: tuple[str, ...] = tuple(sorted(_BEDROCK_PROVIDERS))
    forbidden_operations: tuple[str, ...] = ("reverse_engineer",)
    max_tier2_calls: int = 64
    max_tier2_spend_usd: float = 25.0

    def validate(self) -> None:
        if self.max_tier2_calls < 0:
            raise ValueError("max_tier2_calls must be non-negative")
        if self.max_tier2_spend_usd < 0:
            raise ValueError("max_tier2_spend_usd must be non-negative")
        overlap = set(self.tier1_families) & set(self.tier2_families)
        if overlap:
            raise ValueError(f"tier families overlap: {sorted(overlap)}")


@dataclass(frozen=True)
class TeacherDecision:
    """The policy's verdict for one escalation signal."""

    tier: TeacherTier
    model: TeacherModel | None
    allowed: bool
    reason: str
    task_id: str
    estimated_cost_usd: float | None = None

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["tier"] = self.tier.value
        if self.model is not None:
            data["model"] = {
                "key": self.model.key,
                "provider": self.model.provider,
                "license_id": self.model.license_id,
                "reasoning_effort": self.model.reasoning_effort,
            }
        return data


def _coerce_family(value: TaskFamily | str) -> TaskFamily:
    if isinstance(value, TaskFamily):
        return value
    try:
        return TaskFamily(str(value))
    except ValueError as exc:
        raise ValueError(f"unknown task family: {value!r}") from exc


def select_teacher(
    signal: EscalationSignal | Mapping[str, Any],
    *,
    config: TeacherPolicyConfig | None = None,
    operation: str = "hint_generation",
) -> TeacherDecision:
    """Choose the teacher tier permitted for a signal.

    The default is no escalation: a task only reaches a teacher when it is a
    genuine zero-pass failure, Tier 2 additionally requires a failed Tier-1
    attempt on a blind family with no public writeup, and any reverse_engineer
    operation is refused outright.

    Args:
        signal: Outcome record or a mapping with the same fields.
        config: Policy thresholds; neutral defaults when omitted.
        operation: Requested teacher operation. Only hint_generation and
            hint_critique are recognised.

    Returns:
        A TeacherDecision. The allowed flag is true only for a permitted
        teacher; students never need one.
    """
    cfg = config or TeacherPolicyConfig()
    cfg.validate()
    if operation in cfg.forbidden_operations:
        return TeacherDecision(
            tier=TeacherTier.NONE,
            model=None,
            allowed=False,
            reason=f"operation {operation!r} is forbidden by the Ergo licence",
            task_id=(
                str(signal.get("task_id", ""))
                if isinstance(signal, Mapping)
                else signal.task_id
            ),
        )
    if operation not in {"hint_generation", "hint_critique"}:
        raise ValueError(f"unknown teacher operation: {operation!r}")

    if isinstance(signal, Mapping):
        record = EscalationSignal(
            task_id=str(signal.get("task_id", "")),
            family=_coerce_family(signal.get("family", TaskFamily.OTHER)),
            passes=int(signal.get("passes", 0)),
            attempts=int(signal.get("attempts", 8)),
            has_writeup=bool(signal.get("has_writeup", False)),
            tier1_attempted=bool(signal.get("tier1_attempted", False)),
            tier1_passes=(
                None
                if signal.get("tier1_passes") is None
                else int(signal["tier1_passes"])
            ),
            student_model=str(signal.get("student_model", "deepseek-v4-flash-0731")),
        )
    else:
        record = signal
    record.validate()

    if record.passes > 0:
        return TeacherDecision(
            tier=TeacherTier.STUDENT,
            model=None,
            allowed=True,
            reason="student already solved the task; no privileged hint needed",
            task_id=record.task_id,
        )
    if cfg.require_zero_passes and record.passes != 0:
        return _none(record, "task is not a zero-pass failure")

    if record.family in cfg.tier2_families:
        if cfg.require_no_writeup_for_tier2 and record.has_writeup:
            return _none(record, "public writeup exists; privileged escalation not allowed")
        if cfg.require_tier1_failure_for_tier2 and not record.tier1_attempted:
            return _none(record, "Tier 1 has not been attempted")
        if cfg.require_tier1_failure_for_tier2 and record.tier1_passes != 0:
            return _none(record, "Tier 1 did not fail the task")
        if cfg.require_full_attempts_for_tier2 and record.attempts < 8:
            return _none(record, "Tier 2 requires a full 0/8 failure")
        if TIER2_MODEL.provider.lower() in {p.lower() for p in cfg.forbidden_providers}:
            return _none(record, "Tier 2 provider is forbidden (Bedrock)")
        return TeacherDecision(
            tier=TeacherTier.TIER2,
            model=TIER2_MODEL,
            allowed=True,
            reason=(
                "0/8 blind failure on both the student and Tier 1; "
                "Ergo via OpenRouter may supply a stripped hint"
            ),
            task_id=record.task_id,
        )

    if record.family in cfg.tier1_families:
        return TeacherDecision(
            tier=TeacherTier.TIER1,
            model=TIER1_MODEL,
            allowed=True,
            reason="white-box/code miss without a patch may use the Tier-1 teacher",
            task_id=record.task_id,
        )

    return _none(record, f"family {record.family.value!r} has no permitted teacher")


def _none(record: EscalationSignal, reason: str) -> TeacherDecision:
    return TeacherDecision(
        tier=TeacherTier.NONE,
        model=None,
        allowed=False,
        reason=reason,
        task_id=record.task_id,
    )


def estimate_cost(
    decision: TeacherDecision,
    *,
    prompt_tokens: int,
    completion_tokens: int,
) -> TeacherDecision:
    """Return the decision with an attached cost estimate.

    Raises:
        ValueError: If no model is selected or token counts are invalid.
    """
    if decision.model is None:
        raise ValueError("decision has no teacher model to price")
    cost = decision.model.cost(
        prompt_tokens=prompt_tokens, completion_tokens=completion_tokens
    )
    return TeacherDecision(
        tier=decision.tier,
        model=decision.model,
        allowed=decision.allowed,
        reason=decision.reason,
        task_id=decision.task_id,
        estimated_cost_usd=round(cost, 6),
    )


class TeacherBudget:
    """Thread-safe counter that caps Tier-2 calls and spend.

    Only Tier-2 calls are metered; Tier 1 is treated as negligible. The guard
    fails closed: once the cap is reached, further reservations are refused.
    """

    def __init__(self, *, max_calls: int = 64, max_spend_usd: float = 25.0) -> None:
        if max_calls < 0 or max_spend_usd < 0:
            raise ValueError("budget limits must be non-negative")
        self.max_calls = max_calls
        self.max_spend_usd = max_spend_usd
        self._calls = 0
        self._spend = 0.0
        self._lock = threading.Lock()

    @property
    def calls(self) -> int:
        return self._calls

    @property
    def spend_usd(self) -> float:
        return round(self._spend, 6)

    def reserve(
        self, decision: TeacherDecision, estimated_cost_usd: float = 0.0
    ) -> bool:
        """Reserve Tier-2 capacity for the decision.

        Returns:
            True when the call is within budget, False when it must be refused.
        """
        if decision.tier is not TeacherTier.TIER2:
            return True
        if estimated_cost_usd < 0:
            raise ValueError("estimated cost must be non-negative")
        with self._lock:
            if self._calls + 1 > self.max_calls:
                return False
            if self._spend + estimated_cost_usd > self.max_spend_usd:
                return False
            self._calls += 1
            self._spend += estimated_cost_usd
            return True

    def snapshot(self) -> dict[str, Any]:
        return {
            "calls": self._calls,
            "spend_usd": self.spend_usd,
            "max_calls": self.max_calls,
            "max_spend_usd": self.max_spend_usd,
        }


def _demo() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Show two-tier escalation decisions.")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args()

    signals = (
        EscalationSignal("solved", TaskFamily.WEB, passes=3),
        EscalationSignal("code-miss", TaskFamily.CODE, passes=0),
        EscalationSignal(
            "blind-ssrf",
            TaskFamily.SSRF,
            passes=0,
            tier1_attempted=True,
            tier1_passes=0,
        ),
        EscalationSignal(
            "written-up",
            TaskFamily.WEB,
            passes=0,
            has_writeup=True,
            tier1_attempted=True,
            tier1_passes=0,
        ),
        EscalationSignal(
            "tier1-solved",
            TaskFamily.AUTH,
            passes=0,
            tier1_attempted=True,
            tier1_passes=2,
        ),
    )
    decisions = [select_teacher(s) for s in signals]
    priced = [
        (
            estimate_cost(d, prompt_tokens=12_000, completion_tokens=1_500)
            if d.model is not None
            else d
        )
        for d in decisions
    ]
    payload = {
        "registry": {"tier1": asdict(TIER1_MODEL), "tier2": asdict(TIER2_MODEL)},
        "decisions": [d.as_dict() for d in priced],
        "budget": TeacherBudget().snapshot(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    for decision in priced:
        model = decision.model.key if decision.model else "-"
        cost = (
            "$" + f"{decision.estimated_cost_usd:.5f}"
            if decision.estimated_cost_usd is not None
            else "-"
        )
        print(
            f"{decision.task_id:14} tier={decision.tier.value:7} "
            f"model={model:28} allowed={decision.allowed!s:5} cost={cost:10} "
            f"reason={decision.reason}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(_demo())
