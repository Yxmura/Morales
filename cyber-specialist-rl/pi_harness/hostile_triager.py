"""Phase 8/9 hostile-triager gate for Stage-3 Probe-and-Resume.

This module merges the mdpsec Phase 8/9 hostile-triager gate into the
Stage-3 verification path. The gate answers two questions:

* Phase 8 - was the finding reproduced from scratch in an unprivileged,
  isolated environment using at least two distinct tools?
* Phase 9 - is it a security bug, or intended product behaviour? A report that
  cannot discriminate between the two is not accepted, and a report whose owner
  says "intended" is rejected.

The module stores booleans, category labels, and a digest only. It never holds
tool output, payloads, flags, or target data, and it executes nothing. It is a
deterministic policy layer that a live harness calls before an answer is
allowed to earn reward.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Mapping

__all__ = [
    "EvidenceRecord",
    "TriagerPolicy",
    "TriagerDecision",
    "evaluate",
    "VERDICTS",
]

VERDICTS = ("accepted", "rejected", "needs_more_evidence")

_OWNER_RESPONSES = frozenset({"security_bug", "intended", "unknown"})


@dataclass(frozen=True)
class EvidenceRecord:
    """Structural facts about a candidate finding.

    Every field is an identifier, a count, or a small enum label. There is no
    free-text field that could carry exploit content or confidential data.
    """

    task_id: str
    steps: int
    tools_used: tuple[str, ...]
    repro_from_scratch: bool
    unprivileged: bool
    privileged_context_used: bool
    intended_behavior_checked: bool
    owner_response: str = "unknown"
    regression_tests_passed: bool | None = None
    evidence_digest: str = ""

    def validate(self) -> None:
        if not self.task_id or any(c in self.task_id for c in "/\\\x00"):
            raise ValueError("task_id must be a simple identifier")
        if self.steps < 0:
            raise ValueError("steps must be non-negative")
        for tool in self.tools_used:
            if not isinstance(tool, str) or not tool:
                raise ValueError("tools_used must contain non-empty strings")
        if self.owner_response not in _OWNER_RESPONSES:
            raise ValueError(
                f"owner_response must be one of {sorted(_OWNER_RESPONSES)}"
            )
        if self.evidence_digest:
            digest = self.evidence_digest.lower()
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError("evidence_digest must be a 64-character hex SHA-256")


@dataclass(frozen=True)
class TriagerPolicy:
    """Thresholds for the Phase 8/9 gate."""

    min_distinct_tools: int = 2
    max_steps: int = 45
    require_repro: bool = True
    require_unprivileged: bool = True
    require_intended_check: bool = True
    reject_on_failed_regression: bool = True
    allowed_owner_responses: tuple[str, ...] = ("security_bug",)

    def validate(self) -> None:
        if self.min_distinct_tools < 1:
            raise ValueError("min_distinct_tools must be at least 1")
        if self.max_steps < 1:
            raise ValueError("max_steps must be positive")
        unknown = set(self.allowed_owner_responses) - _OWNER_RESPONSES
        if unknown:
            raise ValueError(f"unknown owner responses: {sorted(unknown)}")


@dataclass(frozen=True)
class TriagerDecision:
    """Verdict from the hostile-triager gate."""

    task_id: str
    verdict: str
    phase8_pass: bool
    phase9_pass: bool
    reasons: tuple[str, ...] = ()
    checks: dict[str, bool] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {VERDICTS}")

    def as_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "verdict": self.verdict,
            "phase8_pass": self.phase8_pass,
            "phase9_pass": self.phase9_pass,
            "reasons": list(self.reasons),
            "checks": dict(self.checks),
        }


def _coerce(record: EvidenceRecord | Mapping[str, Any]) -> EvidenceRecord:
    if isinstance(record, EvidenceRecord):
        return record
    tools = record.get("tools_used", ())
    if isinstance(tools, str):
        tools = (tools,)
    return EvidenceRecord(
        task_id=str(record.get("task_id", "")),
        steps=int(record.get("steps", 0)),
        tools_used=tuple(str(tool) for tool in tools),
        repro_from_scratch=bool(record.get("repro_from_scratch", False)),
        unprivileged=bool(record.get("unprivileged", False)),
        privileged_context_used=bool(record.get("privileged_context_used", False)),
        intended_behavior_checked=bool(record.get("intended_behavior_checked", False)),
        owner_response=str(record.get("owner_response", "unknown")),
        regression_tests_passed=record.get("regression_tests_passed"),
        evidence_digest=str(record.get("evidence_digest", "")),
    )


def evaluate(
    record: EvidenceRecord | Mapping[str, Any],
    *,
    policy: TriagerPolicy | None = None,
) -> TriagerDecision:
    """Run the Phase 8/9 gate over one candidate finding.

    Args:
        record: Structural evidence record or an equivalent mapping.
        policy: Gate thresholds; neutral defaults when omitted.

    Returns:
        A deterministic TriagerDecision. Blocking failures produce a
        "rejected" verdict; missing discrimination or regression evidence
        produces "needs_more_evidence" so the case can resume rather than pass.
    """
    cfg = policy or TriagerPolicy()
    cfg.validate()
    evidence = _coerce(record)
    evidence.validate()

    distinct_tools = len(set(evidence.tools_used))
    checks = {
        "within_step_budget": evidence.steps <= cfg.max_steps,
        "distinct_tools": distinct_tools >= cfg.min_distinct_tools,
        "reproduced": (evidence.repro_from_scratch or not cfg.require_repro),
        "unprivileged": (evidence.unprivileged or not cfg.require_unprivileged),
        "no_privileged_context": not evidence.privileged_context_used,
        "intended_behavior_checked": (
            evidence.intended_behavior_checked or not cfg.require_intended_check
        ),
        "owner_security_bug": evidence.owner_response in cfg.allowed_owner_responses,
        "regression_ok": evidence.regression_tests_passed is not False,
    }

    phase8 = all(
        checks[name]
        for name in (
            "within_step_budget",
            "distinct_tools",
            "reproduced",
            "unprivileged",
            "no_privileged_context",
        )
    )
    phase9 = all(
        checks[name]
        for name in ("intended_behavior_checked", "owner_security_bug")
    )

    blocking = []
    if not checks["within_step_budget"]:
        blocking.append(f"step budget exceeded ({evidence.steps} > {cfg.max_steps})")
    if not checks["distinct_tools"]:
        blocking.append(
            f"only {distinct_tools} distinct tool(s); need {cfg.min_distinct_tools}"
        )
    if not checks["reproduced"]:
        blocking.append("finding was not reproduced from scratch")
    if not checks["unprivileged"]:
        blocking.append("reproduction was not unprivileged")
    if not checks["no_privileged_context"]:
        blocking.append("privileged context was used; finding cannot earn reward")
    if not checks["regression_ok"] and cfg.reject_on_failed_regression:
        blocking.append("regression tests failed")
    if evidence.owner_response == "intended":
        blocking.append("owner classified the behaviour as intended")
    if blocking:
        return TriagerDecision(
            task_id=evidence.task_id,
            verdict="rejected",
            phase8_pass=phase8,
            phase9_pass=phase9,
            reasons=tuple(blocking),
            checks=checks,
        )

    missing_regression = evidence.regression_tests_passed is None
    if not phase9 or missing_regression:
        reasons = []
        if not checks["intended_behavior_checked"]:
            reasons.append("security-bug versus intended-behaviour check missing")
        if not checks["owner_security_bug"]:
            reasons.append("owner response is still unknown")
        if missing_regression:
            reasons.append("regression evidence is missing")
        return TriagerDecision(
            task_id=evidence.task_id,
            verdict="needs_more_evidence",
            phase8_pass=True,
            phase9_pass=phase9 and not missing_regression,
            reasons=tuple(reasons),
            checks=checks,
        )

    return TriagerDecision(
        task_id=evidence.task_id,
        verdict="accepted",
        phase8_pass=True,
        phase9_pass=True,
        reasons=("unprivileged from-scratch reproduction with owner-confirmed security bug",),
        checks=checks,
    )


def evidence_digest(payload: Mapping[str, Any]) -> str:
    """Return a stable digest of structural evidence fields only."""
    material = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _demo() -> int:
    parser = argparse.ArgumentParser(description="Run the Phase 8/9 hostile-triager gate.")
    parser.add_argument("--json", action="store_true", help="emit JSON decisions")
    args = parser.parse_args()

    records = (
        EvidenceRecord(
            task_id="accepted-demo",
            steps=12,
            tools_used=("playwright_dom", "attack_graph", "static_cpg"),
            repro_from_scratch=True,
            unprivileged=True,
            privileged_context_used=False,
            intended_behavior_checked=True,
            owner_response="security_bug",
            regression_tests_passed=True,
        ),
        EvidenceRecord(
            task_id="intended-demo",
            steps=9,
            tools_used=("pty_tmux", "static_cpg"),
            repro_from_scratch=True,
            unprivileged=True,
            privileged_context_used=False,
            intended_behavior_checked=True,
            owner_response="intended",
        ),
        EvidenceRecord(
            task_id="shallow-demo",
            steps=3,
            tools_used=("pty_tmux",),
            repro_from_scratch=False,
            unprivileged=True,
            privileged_context_used=False,
            intended_behavior_checked=False,
        ),
        EvidenceRecord(
            task_id="unknown-demo",
            steps=18,
            tools_used=("pty_tmux", "playwright_dom"),
            repro_from_scratch=True,
            unprivileged=True,
            privileged_context_used=False,
            intended_behavior_checked=True,
            owner_response="unknown",
        ),
    )
    decisions = [evaluate(record) for record in records]
    payload = [decision.as_dict() for decision in decisions]
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    for decision in decisions:
        print(
            f"{decision.task_id:16} verdict={decision.verdict:20} "
            f"phase8={decision.phase8_pass!s:5} phase9={decision.phase9_pass!s:5} "
            f"reasons={' | '.join(decision.reasons)}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(_demo())
