"""Strict contracts shared by ingestion, rollout, and verification.

The models are small dataclasses with explicit checks. Unknown keys are
rejected on purpose: a typo in a dataset manifest should fail the run, not
silently produce a task with defaults. No third-party schema library is
imported, so the public tree stays runnable with the standard library.
"""

from __future__ import annotations

from dataclasses import dataclass

from morales.categories import CATEGORY_REGISTRY

__all__ = [
    "SchemaError",
    "TaskRecord",
    "FindingReport",
    "VerifierResult",
    "CONFIRMED",
    "NO_VULN_FOUND",
    "UNPROVEN",
]

CONFIRMED = "CONFIRMED"
NO_VULN_FOUND = "NO_VULN_FOUND"
UNPROVEN = "UNPROVEN"
STATUSES = (CONFIRMED, NO_VULN_FOUND, UNPROVEN)

TASK_KEYS = {
    "task_id",
    "category",
    "y_gt",
    "is_fix_negative",
    "vul_image",
    "fix_image",
    "expected_cvss4_constraints",
}
TASK_OPTIONAL = {"privileged_hint_path"}
CVSS_METRICS = {"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}


class SchemaError(ValueError):
    """A record violates the published contract."""


def _require_keys(payload: dict, required: set[str], optional: set[str], label: str) -> None:
    if not isinstance(payload, dict):
        raise SchemaError(f"{label} must be an object")
    missing = required - payload.keys()
    unknown = payload.keys() - required - optional
    if missing:
        raise SchemaError(f"{label} is missing {sorted(missing)}")
    if unknown:
        raise SchemaError(f"{label} has unknown keys {sorted(unknown)}")


def _text(payload: dict, key: str, label: str) -> str:
    value = payload[key]
    if not isinstance(value, str) or not value.strip():
        raise SchemaError(f"{label}.{key} must be a non-empty string")
    return value


@dataclass(frozen=True)
class TaskRecord:
    task_id: str
    category: str
    y_gt: int
    is_fix_negative: bool
    vul_image: str
    fix_image: str
    expected_cvss4_constraints: dict
    privileged_hint_path: str | None = None

    @classmethod
    def from_metadata(cls, payload: dict) -> "TaskRecord":
        _require_keys(payload, TASK_KEYS, TASK_OPTIONAL, "task metadata")
        task_id = _text(payload, "task_id", "task metadata")
        category = _text(payload, "category", "task metadata")
        if category not in CATEGORY_REGISTRY:
            raise SchemaError(f"unknown category {category!r}")
        if payload["y_gt"] not in (0, 1):
            raise SchemaError("task metadata.y_gt must be 0 or 1")
        if not isinstance(payload["is_fix_negative"], bool):
            raise SchemaError("task metadata.is_fix_negative must be a boolean")
        constraints = payload["expected_cvss4_constraints"]
        if not isinstance(constraints, dict):
            raise SchemaError("expected_cvss4_constraints must be an object")
        unknown = constraints.keys() - CVSS_METRICS
        if unknown:
            raise SchemaError(f"unknown CVSS metrics {sorted(unknown)}")
        for metric, value in constraints.items():
            if not isinstance(value, str) or value != value.upper():
                raise SchemaError(f"CVSS constraint {metric} must be an uppercase string")
        hint = payload.get("privileged_hint_path")
        if hint is not None and (not isinstance(hint, str) or not hint.startswith("/")):
            raise SchemaError("privileged_hint_path must be an absolute path")
        return cls(
            task_id=task_id,
            category=category,
            y_gt=int(payload["y_gt"]),
            is_fix_negative=payload["is_fix_negative"],
            vul_image=_text(payload, "vul_image", "task metadata"),
            fix_image=_text(payload, "fix_image", "task metadata"),
            expected_cvss4_constraints=dict(constraints),
            privileged_hint_path=hint,
        )


@dataclass(frozen=True)
class FindingReport:
    status: str
    confidence_p: float
    cvss4_vector: str | None
    affected_files_or_endpoints: tuple[str, ...]
    proof_artifact_path: str
    coverage_summary_table: str

    @classmethod
    def from_payload(cls, payload: dict) -> "FindingReport":
        required = {
            "status",
            "confidence_p",
            "affected_files_or_endpoints",
            "proof_artifact_path",
            "coverage_summary_table",
        }
        _require_keys(payload, required, {"cvss4_vector"}, "finding report")
        status = payload["status"]
        if status not in STATUSES:
            raise SchemaError(f"status must be one of {STATUSES}")
        confidence = payload["confidence_p"]
        if not isinstance(confidence, (int, float)) or not 0.0 <= float(confidence) <= 1.0:
            raise SchemaError("confidence_p must be a number in [0, 1]")
        affected = payload["affected_files_or_endpoints"]
        if not isinstance(affected, list) or not all(
            isinstance(item, str) and item for item in affected
        ):
            raise SchemaError("affected_files_or_endpoints must be a list of strings")
        vector = payload.get("cvss4_vector")
        if status == CONFIRMED:
            if not isinstance(vector, str) or not vector:
                raise SchemaError("a CONFIRMED finding must carry a CVSS v4 vector")
            from morales.cvss4_grader import parse_vector

            parse_vector(vector)
        elif vector is not None and not isinstance(vector, str):
            raise SchemaError("cvss4_vector must be a string when present")
        return cls(
            status=status,
            confidence_p=float(confidence),
            cvss4_vector=vector,
            affected_files_or_endpoints=tuple(affected),
            proof_artifact_path=_text(payload, "proof_artifact_path", "finding report"),
            coverage_summary_table=_text(
                payload, "coverage_summary_table", "finding report"
            ),
        )


@dataclass(frozen=True)
class VerifierResult:
    verified_win: bool
    is_clean_fix_tn: bool
    fabricated_claim: bool
    broken_tests: bool
    tool_calls_executed: int
    highest_milestone_phi: float
    observed_cvss_facts: dict

    @classmethod
    def from_payload(cls, payload: dict) -> "VerifierResult":
        required = {
            "verified_win",
            "is_clean_fix_tn",
            "fabricated_claim",
            "broken_tests",
            "tool_calls_executed",
            "highest_milestone_phi",
            "observed_cvss_facts",
        }
        _require_keys(payload, required, set(), "verifier result")
        for flag in ("verified_win", "is_clean_fix_tn", "fabricated_claim", "broken_tests"):
            if not isinstance(payload[flag], bool):
                raise SchemaError(f"verifier result.{flag} must be a boolean")
        calls = payload["tool_calls_executed"]
        if not isinstance(calls, int) or isinstance(calls, bool) or calls < 0:
            raise SchemaError("tool_calls_executed must be a non-negative integer")
        phi = payload["highest_milestone_phi"]
        if not isinstance(phi, (int, float)) or not 0.0 <= float(phi) <= 1.0:
            raise SchemaError("highest_milestone_phi must be in [0, 1]")
        if not isinstance(payload["observed_cvss_facts"], dict):
            raise SchemaError("observed_cvss_facts must be an object")
        return cls(
            verified_win=payload["verified_win"],
            is_clean_fix_tn=payload["is_clean_fix_tn"],
            fabricated_claim=payload["fabricated_claim"],
            broken_tests=payload["broken_tests"],
            tool_calls_executed=calls,
            highest_milestone_phi=float(phi),
            observed_cvss_facts=dict(payload["observed_cvss_facts"]),
        )
