"""CVSS v4.0 base scores, computed from the specification tables.

The scoring algorithm is a port of the CVSS v4.0 reference implementation
published with the specification: MacroVector classification (EQ1-EQ6), a
highest-severity vector per MacroVector, then proportional interpolation from
the next-lower MacroVector scores. ``morales/cvss4_data.py`` holds the tables.

Base score only. Optional metrics (E, CR, IR, AR) are accepted, default to X
and resolve the way the specification says (worst case), which is exactly what
the base score uses. Modified metrics are out of scope: this repository scores
evidence, not a second environmental pass.

Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

from morales.cvss4_data import (
    BASE_VALUES,
    MAX_COMPOSED,
    MAX_SEVERITY,
    OPTIONAL_VALUES,
    SCORE,
)

__all__ = [
    "PREFIX",
    "VectorError",
    "base_score",
    "macro_vector",
    "parse_vector",
    "score",
    "severity",
]

PREFIX = "CVSS:4.0/"
BASE_ORDER = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
OPTIONAL_ORDER = ("E", "CR", "IR", "AR")

# Optional metrics default to X, which resolves to the worst case.
_OPTIONAL_DEFAULTS = {"E": "A", "CR": "H", "IR": "H", "AR": "H"}

# Severity distance between two values of one metric, in 0.1 steps. The order
# matches the specification's value order in ``BASE_VALUES``.
_STEPS = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

_STEP = 0.1
_EPSILON = 10**-6


class VectorError(ValueError):
    """The string is not a valid CVSS v4.0 vector."""


def parse_vector(vector: str) -> dict[str, str]:
    """Parse a CVSS v4.0 vector into metrics, filling optional metrics with X."""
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
        if key in BASE_VALUES:
            allowed = BASE_VALUES[key]
        elif key in OPTIONAL_VALUES:
            allowed = OPTIONAL_VALUES[key]
        else:
            raise VectorError(f"unknown metric {key}")
        if value not in allowed:
            raise VectorError(f"metric {key} has invalid value {value!r}")
        metrics[key] = value

    missing = [key for key in BASE_ORDER if key not in metrics]
    if missing:
        raise VectorError(f"missing base metrics {missing}")
    for key in OPTIONAL_ORDER:
        metrics.setdefault(key, "X")
    return metrics


def _resolved(metrics: dict[str, str]) -> dict[str, str]:
    """Resolve X on optional metrics to its worst-case value."""
    resolved = dict(metrics)
    for key, default in _OPTIONAL_DEFAULTS.items():
        if resolved.get(key, "X") == "X":
            resolved[key] = default
    return resolved


def macro_vector(metrics: dict[str, str]) -> str:
    """Return the six-digit MacroVector id for already-resolved metrics."""
    value = _resolved(metrics)
    av, pr, ui = value["AV"], value["PR"], value["UI"]

    if av == "N" and pr == "N" and ui == "N":
        eq1 = 0
    elif (av == "N" or pr == "N" or ui == "N") and av != "P":
        eq1 = 1
    else:
        eq1 = 2

    eq2 = 0 if value["AC"] == "L" and value["AT"] == "N" else 1

    if value["VC"] == "H" and value["VI"] == "H":
        eq3 = 0
    elif value["VC"] == "H" or value["VI"] == "H" or value["VA"] == "H":
        eq3 = 1
    else:
        eq3 = 2

    if value["SC"] == "H" or value["SI"] == "H" or value["SA"] == "H":
        eq4 = 1
    else:
        eq4 = 2

    eq5 = {"A": 0, "P": 1, "U": 2}[value["E"]]

    eq6 = 0 if (
        (value["CR"] == "H" and value["VC"] == "H")
        or (value["IR"] == "H" and value["VI"] == "H")
        or (value["AR"] == "H" and value["VA"] == "H")
    ) else 1

    return f"{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}"


def _extract(metric: str, bundle: str) -> str:
    start = bundle.index(metric + ":") + len(metric) + 1
    rest = bundle[start:]
    end = rest.find("/")
    return rest if end < 0 else rest[:end]


def _round(x: float) -> float:
    # Round half away from zero, tolerant of binary float noise.
    return float(Decimal(x + _EPSILON).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP))


def _is_total_loss(metrics: dict[str, str]) -> bool:
    return all(metrics[key] == "N" for key in ("VC", "VI", "VA", "SC", "SI", "SA"))


def _next_lower(macro: str, index: int, delta: int = 1) -> str:
    digits = [int(char) for char in macro]
    digits[index] += delta
    return "".join(str(digit) for digit in digits)


def _interpolate(metrics: dict[str, str], macro: str) -> float:
    value = _resolved(metrics)
    lookup = SCORE[macro]
    digits = [int(char) for char in macro]
    eq3, eq6 = digits[2], digits[5]

    if eq3 == 2:
        eq3eq6_lower = SCORE.get(_next_lower(macro, 2))
    elif eq3 == 1 and eq6 == 1:
        eq3eq6_lower = SCORE.get(_next_lower(macro, 2))
    elif eq3 == 0 and eq6 == 1:
        eq3eq6_lower = SCORE.get(_next_lower(macro, 2))
    elif eq3 == 1 and eq6 == 0:
        eq3eq6_lower = SCORE.get(_next_lower(macro, 5))
    else:
        options = [
            score
            for score in (
                SCORE.get(_next_lower(macro, 2)),
                SCORE.get(_next_lower(macro, 5)),
            )
            if score is not None
        ]
        eq3eq6_lower = max(options) if options else None

    lower_scores: list[float | None] = [
        SCORE.get(_next_lower(macro, 0)),
        SCORE.get(_next_lower(macro, 1)),
        eq3eq6_lower,
        SCORE.get(_next_lower(macro, 3)),
        SCORE.get(_next_lower(macro, 4)),
    ]

    max_vectors: list[dict[str, str]] = []
    for eq1_max in MAX_COMPOSED["eq1"][digits[0]]:
        for eq2_max in MAX_COMPOSED["eq2"][digits[1]]:
            for eq3_max in MAX_COMPOSED["eq3"][eq3][eq6]:
                for eq4_max in MAX_COMPOSED["eq4"][digits[3]]:
                    for eq5_max in MAX_COMPOSED["eq5"][digits[4]]:
                        bundle = eq1_max + eq2_max + eq3_max + eq4_max + eq5_max
                        max_vectors.append(
                            {
                                "AV": _extract("AV", bundle),
                                "PR": _extract("PR", bundle),
                                "UI": _extract("UI", bundle),
                                "AC": _extract("AC", bundle),
                                "AT": _extract("AT", bundle),
                                "VC": _extract("VC", bundle),
                                "VI": _extract("VI", bundle),
                                "VA": _extract("VA", bundle),
                                "SC": _extract("SC", bundle),
                                "SI": _extract("SI", bundle),
                                "SA": _extract("SA", bundle),
                                "CR": _extract("CR", bundle),
                                "IR": _extract("IR", bundle),
                                "AR": _extract("AR", bundle),
                                "E": _extract("E", bundle),
                            }
                        )

    chosen: dict[str, str] | None = None
    for max_vector in max_vectors:
        distances = {
            key: _STEPS[key][value[key]] - _STEPS[key][max_vector[key]]
            for key in _STEPS
        }
        if all(distance >= 0 for distance in distances.values()):
            chosen = max_vector
            break
    if chosen is None:
        return _round(lookup)

    distances = {
        key: _STEPS[key][value[key]] - _STEPS[key][chosen[key]] for key in _STEPS
    }
    severity = {
        0: distances["AV"] + distances["PR"] + distances["UI"],
        1: distances["AC"] + distances["AT"],
        2: distances["VC"] + distances["VI"] + distances["VA"]
        + distances["CR"] + distances["IR"] + distances["AR"],
        3: distances["SC"] + distances["SI"] + distances["SA"],
    }
    depth = {
        0: MAX_SEVERITY["eq1"][digits[0]] * _STEP,
        1: MAX_SEVERITY["eq2"][digits[1]] * _STEP,
        2: MAX_SEVERITY["eq3eq6"][eq3][eq6] * _STEP,
        3: MAX_SEVERITY["eq4"][digits[3]] * _STEP,
    }

    total = 0.0
    counted = 0
    for index, lower in enumerate(lower_scores):
        if lower is None or lower < 0:
            continue
        available = lookup - lower
        if available < 0:
            continue
        counted += 1
        if index == 4:
            continue
        span = depth[index]
        total += available * (severity[index] / span if span else 0.0)

    mean = total / counted if counted else 0.0
    return _round(max(0.0, min(10.0, lookup - mean)))


def base_score(vector: str | dict[str, str]) -> float:
    """Return the CVSS v4.0 base score for a vector string or parsed metrics."""
    metrics = parse_vector(vector) if isinstance(vector, str) else _resolved(vector)
    if _is_total_loss(metrics):
        return 0.0
    macro = macro_vector(metrics)
    return _interpolate(metrics, macro)


def severity(base: float) -> str:
    """Return the qualitative severity band for a base score."""
    if base == 0.0:
        return "None"
    if base <= 3.9:
        return "Low"
    if base <= 6.9:
        return "Medium"
    if base <= 8.9:
        return "High"
    return "Critical"


def score(vector: str) -> dict:
    """Return metrics, MacroVector, base score, and band for one vector."""
    metrics = parse_vector(vector)
    value = base_score(metrics)
    return {
        "metrics": metrics,
        "macro_vector": macro_vector(metrics),
        "base_score": value,
        "severity": severity(value),
    }
