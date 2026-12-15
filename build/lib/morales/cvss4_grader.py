"""CVSS v4 base score plus anti-inflation calibration.

Two jobs, one module:

* compute the real CVSS v4.0 base score for the claimed vector, using the
  specification tables in ``morales/cvss4.py``, so a finding carries a number
  instead of only a vector string;
* penalise claims that contradict facts the sandbox observed: an
  unauthenticated-scope claim when the agent used a session, no-interaction
  when the browser had to be driven, client-side impact scored as host
  confidentiality, or no attack complexity on a race.

The penalty is capped at ``MAX_PENALTY`` so it calibrates severity without
overpowering a verified exploit. A malformed vector costs the smaller
``MALFORMED_PENALTY``.
"""

from __future__ import annotations

from morales.cvss4 import (
    PREFIX,
    VectorError,
    base_score,
    parse_vector,
    score,
    severity,
)

__all__ = [
    "MAX_PENALTY",
    "MALFORMED_PENALTY",
    "PREFIX",
    "VectorError",
    "assess",
    "base_score",
    "parse_vector",
    "score",
    "severity",
]

MAX_PENALTY = 0.25
MALFORMED_PENALTY = 0.10


def assess(vector: str, observed: dict | None = None) -> dict:
    """Return the base score, its band, and the calibration penalty.

    ``penalty`` is a non-negative amount to subtract from the reward, capped at
    ``MAX_PENALTY``. ``reasons`` names each contradiction with the observed
    facts, so the penalty is auditable rather than a black box.
    """
    observed = observed or {}
    try:
        metrics = parse_vector(vector)
    except VectorError as error:
        return {
            "valid": False,
            "metrics": {},
            "base_score": None,
            "severity": None,
            "penalty": MALFORMED_PENALTY,
            "reasons": [str(error)],
        }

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

    value = base_score(metrics)
    return {
        "valid": True,
        "metrics": metrics,
        "base_score": value,
        "severity": severity(value),
        "penalty": min(MAX_PENALTY, penalty),
        "reasons": reasons,
    }
