"""CVSS v4 vector validation and anti-inflation calibration.

This module checks that a claimed vector is well formed and penalises claims
that contradict facts the sandbox observed: an unauthenticated-scope claim
when the agent used a session, no-interaction when the browser had to be
driven, client-side impact scored as host confidentiality, or no attack
complexity on a race.

It does not reimplement the CVSS v4 base-score lookup. Severity is the
vector's job; this module only refuses malformed vectors and calibrates
inflation against evidence. Keeping the lookup out avoids a second, drifting
implementation of a 270-entry spec.
"""

from __future__ import annotations

__all__ = ["VectorError", "parse_vector", "assess", "MAX_PENALTY"]

PREFIX = "CVSS:4.0/"
MAX_PENALTY = 0.25

_ALLOWED = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "AT": {"N", "P"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"},
    "VI": {"H", "L", "N"},
    "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"},
    "SI": {"H", "L", "N"},
    "SA": {"H", "L", "N"},
}
ORDER = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")


class VectorError(ValueError):
    """The vector is not a valid CVSS v4 base vector."""


def parse_vector(vector: str) -> dict[str, str]:
    if not isinstance(vector, str) or not vector.startswith(PREFIX):
        raise VectorError(f"vector must start with {PREFIX}")
    body = vector[len(PREFIX):]
    if not body:
        raise VectorError("vector has no metrics")

    metrics: dict[str, str] = {}
    for part in body.split("/"):
        key, separator, value = part.partition(":")
        if not separator:
            raise VectorError(f"metric {part!r} is not KEY:VALUE")
        if key in metrics:
            raise VectorError(f"duplicate metric {key}")
        if key not in _ALLOWED:
            raise VectorError(f"unknown metric {key}")
        if value not in _ALLOWED[key]:
            raise VectorError(f"metric {key} has invalid value {value!r}")
        metrics[key] = value

    missing = [key for key in ORDER if key not in metrics]
    if missing:
        raise VectorError(f"missing base metrics {missing}")
    return metrics


def assess(vector: str, observed: dict | None = None) -> dict:
    """Return the vector's parsed metrics and the calibration penalty.

    ``penalty`` is a non-negative amount to subtract from the reward, capped at
    ``MAX_PENALTY``. ``reasons`` names each contradiction with the observed
    facts, so the penalty is auditable rather than a black box.
    """
    observed = observed or {}
    try:
        metrics = parse_vector(vector)
    except VectorError as error:
        return {"valid": False, "metrics": {}, "penalty": 0.10, "reasons": [str(error)]}

    reasons: list[str] = []
    penalty = 0.0
    if observed.get("authenticated") and metrics["PR"] == "N":
        reasons.append("PR:N claimed, but an authenticated session was used")
        penalty += 0.15
    if observed.get("user_interaction") and metrics["UI"] == "N":
        reasons.append("UI:N claimed, but the victim had to interact")
        penalty += 0.15
    if observed.get("client_side_only") and (
        metrics["VC"] == "H" or metrics["VI"] == "H"
    ):
        reasons.append("host impact claimed for a client-side-only bug")
        penalty += 0.15
    if observed.get("race_or_multi_precondition") and metrics["AT"] == "N":
        reasons.append("AT:N claimed on a multi-precondition or race task")
        penalty += 0.10

    return {
        "valid": True,
        "metrics": metrics,
        "penalty": min(MAX_PENALTY, penalty),
        "reasons": reasons,
    }
