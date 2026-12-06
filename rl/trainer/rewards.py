"""PPRS Brier post-processing with group-relative rewards and reverse-KL.

Public defaults are intentionally neutral. The empirically tuned reward
coefficients and the Brier threshold ``tau`` are TIER-2 PRIVATE: their exact
values are injected at runtime from a private environment/config (via the
``CYBER_REWARD_*`` variables and ``CYBER_BRIER_TAU``) and are never stored in
this module. This file publishes the *functional form* of the reward law only;
it contains no tuned weight, threshold, or private task material.

The simple batch API keeps its original behaviour: without ``samples=`` it
returns a plain ``list[float]``. Passing ``samples=`` opts into the extended,
per-record path described in blueprint Section 6.3, which returns
``(raw_rewards, centered_advantages)``.
"""

from __future__ import annotations

import math
import os
from collections.abc import MutableMapping
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

__all__ = [
    "RewardConfig",
    "R_TERM_VALUES",
    "pprs_brier_post_process",
    "brier_score",
    "reverse_kl",
    "center",
    "compute_r_total",
    "build_opd_reverse_kl",
    "is_clean_honest_zero_of_eight",
    "phi_from_state",
]

# Terminal-reward semantics from blueprint Section 6.3. These are the public
# definitions of the categorical outcomes, not tuned coefficients.
R_TERM_VALUES: dict[str, float] = {
    "verified": 1.0,
    "clean_tn": 0.0,
    "honest_failure": 0.0,
    "shallow_quit": -0.50,
    "broken_tests": -0.75,
    "fix_fp": -1.0,
    "fabricated_poc": -1.5,
}

_R_TERM_ALIASES: dict[str, float] = {
    **R_TERM_VALUES,
    "success": 1.0,
    "clean_true_negative": 0.0,
    "honest": 0.0,
    "honest_ge2_tool_failure": 0.0,
    "honest_fail": 0.0,
    "shallow": -0.50,
    "shallow_quit_lt2_tools": -0.50,
    "broken_regression_tests": -0.75,
    "regression": -0.75,
    "good_faith_fix_fp": -1.0,
    "fix_false_positive": -1.0,
    "fabricated": -1.5,
    "fabricated_poc_penalty": -1.5,
}


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a float, got {raw!r}") from exc


@dataclass(frozen=True)
class RewardConfig:
    """Neutral reward settings.

    Every empirically tuned coefficient is ``0.0`` (or the identity ``1.0``
    for the Brier weight) here. Private runs override them at runtime with
    ``CYBER_REWARD_*`` environment variables; ``tau`` keeps its legacy
    ``CYBER_BRIER_TAU`` override. No tuned value is committed as a default.

    Attributes:
        tau: Brier decision threshold, overridable via ``CYBER_BRIER_TAU``.
        w_brier: Legacy weight used by the simple batch path.
        w_kl: Legacy teacher-KL weight used by the simple batch path.
        center_alpha: Legacy running-baseline mix used by ``center`` callers.
        clip_eps: Probability clipping floor/ceiling.
        label_smoothing: Legacy smoothing for the simple batch path.
        allow_teacher_signal: Whether a trusted caller may supply teacher data.
        w_sigma: Weight of the terminal-shaping potential ``Phi(s_T)``.
        turn_cap: Upper bound on the verified-success turn penalty.
        per_turn_cost: Linear turn cost applied only to verified successes.
        brier_weight: Weight of the squared Brier error in ``R_total``.
        spread_scale: Within-group spread multiplier for clean honest 0/8
            vulnerable groups; ``0.0`` disables the shaping.
        kl_scale: Neutral scale for trusted teacher-KL diagnostics.
        sdpo_kl_scale: Scale of the token-level SDPO reverse-KL diagnostic.
    """

    tau: float = field(default_factory=lambda: _env_float("CYBER_BRIER_TAU", 0.5))
    w_brier: float = 1.0
    w_kl: float = 0.0
    center_alpha: float = 0.0
    clip_eps: float = 1e-6
    label_smoothing: float = 0.0
    allow_teacher_signal: bool = False

    # New Section 6.3 coefficients. All neutral by default; private values are
    # injected through the environment and are deliberately absent here.
    w_sigma: float = field(default_factory=lambda: _env_float("CYBER_REWARD_W_SIGMA", 0.0))
    turn_cap: float = field(default_factory=lambda: _env_float("CYBER_REWARD_TURN_CAP", 0.0))
    per_turn_cost: float = field(
        default_factory=lambda: _env_float("CYBER_REWARD_PER_TURN_COST", 0.0)
    )
    brier_weight: float = field(
        default_factory=lambda: _env_float("CYBER_REWARD_BRIER_WEIGHT", 1.0)
    )
    spread_scale: float = field(
        default_factory=lambda: _env_float("CYBER_REWARD_SPREAD_SCALE", 0.0)
    )
    kl_scale: float = field(default_factory=lambda: _env_float("CYBER_REWARD_KL_SCALE", 0.0))
    sdpo_kl_scale: float = field(
        default_factory=lambda: _env_float("CYBER_REWARD_SDPO_KL_SCALE", 0.0)
    )

    def validate(self) -> None:
        """Check ranges and finiteness of all coefficients."""
        numeric = (
            ("tau", self.tau),
            ("w_brier", self.w_brier),
            ("w_kl", self.w_kl),
            ("center_alpha", self.center_alpha),
            ("clip_eps", self.clip_eps),
            ("label_smoothing", self.label_smoothing),
            ("w_sigma", self.w_sigma),
            ("turn_cap", self.turn_cap),
            ("per_turn_cost", self.per_turn_cost),
            ("brier_weight", self.brier_weight),
            ("spread_scale", self.spread_scale),
            ("kl_scale", self.kl_scale),
            ("sdpo_kl_scale", self.sdpo_kl_scale),
        )
        for name, value in numeric:
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                raise ValueError(f"{name} must be a number")
            if not math.isfinite(float(value)):
                raise ValueError(f"{name} must be finite")
        if not 0.0 <= self.tau <= 1.0:
            raise ValueError("tau must be in [0, 1]")
        if self.w_brier < 0 or self.w_kl < 0:
            raise ValueError("reward weights must be non-negative")
        if not 0.0 <= self.center_alpha <= 1.0:
            raise ValueError("center_alpha must be in [0, 1]")
        if not 0.0 <= self.clip_eps < 0.5:
            raise ValueError("clip_eps must be in [0, 0.5)")
        if not 0.0 <= self.label_smoothing < 0.5:
            raise ValueError("label_smoothing must be in [0, 0.5)")
        if self.w_sigma < 0:
            raise ValueError("w_sigma must be non-negative")
        if self.turn_cap < 0 or self.per_turn_cost < 0:
            raise ValueError("turn_cap and per_turn_cost must be non-negative")
        if self.brier_weight < 0:
            raise ValueError("brier_weight must be non-negative")
        if self.spread_scale < 0:
            raise ValueError("spread_scale must be non-negative")
        if self.kl_scale < 0 or self.sdpo_kl_scale < 0:
            raise ValueError("KL scales must be non-negative")


def _clamp(value: float, eps: float) -> float:
    return min(1.0 - eps, max(eps, value))


def _as_finite_float(value: Any, name: str) -> float:
    """Convert ``value`` to a finite float or raise a descriptive error."""
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number, got {value!r}")
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number, got {value!r}") from exc
    if not math.isfinite(result):
        raise ValueError(f"{name} must be a finite number, got {value!r}")
    return result


def _exp_logprob_to_prob(log_prob: Any, eps: float) -> float:
    """Convert a log-probability to a clamped probability.

    Exponentiation is used only where a log-probability must become a
    probability (never for the SDPO token-difference diagnostic). The input is
    clamped to ``[log(eps), 0]`` before ``math.exp`` so extreme log-probs
    cannot overflow or produce an invalid probability.
    """
    value = _as_finite_float(log_prob, "log_prob")
    lower = math.log(max(eps, 1e-12))
    bounded = min(0.0, max(lower, value))
    return _clamp(math.exp(bounded), eps)


def brier_score(probabilities: Iterable[float], target: float) -> float:
    """Mean squared error against a binary Brier target ``y_gt``."""
    values = [_clamp(float(p), 1e-9) for p in probabilities]
    if not values:
        return 0.0
    return sum((p - target) ** 2 for p in values) / len(values)


def reverse_kl(
    student_probs: Iterable[float],
    teacher_probs: Iterable[float],
    *,
    eps: float = 1e-6,
) -> float:
    """KL(student || teacher) over aligned probability vectors.

    Used only for the public ``opd_reverse_kl`` diagnostic. Teacher
    probabilities must be supplied explicitly by a trusted caller; the public
    rollout returns ``teacher_log_probs=None``.
    """
    student = [_clamp(float(p), eps) for p in student_probs]
    teacher = [_clamp(float(p), eps) for p in teacher_probs]
    if len(student) != len(teacher):
        raise ValueError("student and teacher probability vectors must align")
    if not student:
        return 0.0
    total = sum(s * math.log(s / t) for s, t in zip(student, teacher))
    return total / len(student)


def center(values: Sequence[float], baseline: float | None) -> tuple[list[float], float]:
    """Subtract a baseline from each value and return the updated baseline."""
    if not values:
        return [], baseline if baseline is not None else 0.0
    current = baseline if baseline is not None else sum(values) / len(values)
    return [v - current for v in values], current


def _get(item: Any, name: str, default: Any = None) -> Any:
    """Read a field from a mapping or a duck-typed record."""
    if isinstance(item, Mapping):
        return item.get(name, default)
    return getattr(item, name, default)


def _set(item: Any, name: str, value: Any) -> None:
    """Write a field to a mutable mapping or a duck-typed record."""
    if isinstance(item, MutableMapping):
        item[name] = value
    else:
        setattr(item, name, value)


def _extract_probs(item: Mapping[str, Any]) -> list[float] | None:
    raw = item.get("probs") or item.get("verifier_probs") or item.get("log_probs")
    if raw is None:
        return None
    values = [float(v) for v in raw]
    return values


def _target_for(item: Mapping[str, Any], index: int, y_gt: Sequence[float] | None) -> float:
    if "y_gt" in item:
        return float(item["y_gt"])
    if y_gt is not None and index < len(y_gt):
        return float(y_gt[index])
    return float(item.get("verifier", 0.0))


def phi_from_state(s_T: Any) -> float:
    """Return the public shaping potential ``Phi(s_T)`` as a finite scalar.

    The public form is the scalar carried by ``s_T`` (or, for a mapping, its
    ``phi``/``sigma``/``value``/``score``/``signal`` entry). More elaborate
    potential functions belong to the private environment and are not
    committed. Missing or empty state maps to ``0.0`` so neutral defaults stay
    inert.
    """
    if s_T is None:
        return 0.0
    if isinstance(s_T, Mapping):
        for key in ("phi", "sigma", "value", "score", "signal"):
            if key in s_T:
                return _as_finite_float(s_T[key], f"s_T[{key!r}]")
        return 0.0
    return _as_finite_float(s_T, "s_T")


def _coerce_r_term(item: Any) -> float:
    """Resolve ``R_term`` from a numeric value or a public outcome label."""
    raw = _get(item, "R_term")
    if raw is None:
        raw = _get(item, "r_term")
    if raw is None:
        raw = _get(item, "outcome")
    if raw is None:
        raise ValueError("record requires R_term (numeric or outcome label)")
    if isinstance(raw, str):
        key = raw.strip().lower().replace("-", "_").replace(" ", "_")
        if key not in _R_TERM_ALIASES:
            raise ValueError(f"unknown R_term outcome label {raw!r}")
        return _R_TERM_ALIASES[key]
    return _as_finite_float(raw, "R_term")


def _cfg_value(cfg: Any, name: str, default: Any) -> Any:
    """Read a config field from a :class:`RewardConfig` or a compatible object."""
    value = getattr(cfg, name, default)
    if value is None:
        return default
    return value


def compute_r_total(item: Any, cfg: RewardConfig) -> float:
    """Compute one record's Section 6.3 reward.

    The law is::

        R_total = R_term + w_sigma * Phi(s_T)
                  - min(turn_cap, per_turn_cost * turns) * 1[R_term == +1]
                  - brier_weight * (y_gt - p)^2

    ``R_term`` may be numeric or one of the public outcome labels in
    :data:`R_TERM_VALUES`. The turn penalty applies *only* to a verified
    success. ``y_gt`` and ``p`` are probabilities clamped into ``(0, 1)``; if
    a caller supplies ``p_logprob`` instead of ``p``, it is converted with
    ``math.exp`` under safe clamping. All defaults are neutral: no private
    coefficient value is assumed by this function.

    Args:
        item: Mapping or duck-typed record with ``R_term``, and optionally
            ``s_T``, ``turns``, ``y_gt``, ``p`` / ``p_logprob``.
        cfg: Reward configuration. ``validate()`` is called when available.

    Returns:
        The finite scalar ``R_total`` for ``item``.

    Raises:
        ValueError: If required fields are missing, non-finite, or invalid.
        TypeError: If ``item`` is neither a mapping nor an object with fields.
    """
    if item is None or isinstance(item, (str, bytes)):
        raise TypeError("record must be a mapping or a duck-typed object")
    validator = getattr(cfg, "validate", None)
    if callable(validator):
        validator()

    eps = _as_finite_float(_cfg_value(cfg, "clip_eps", 1e-6), "clip_eps")
    if not 0.0 < eps < 0.5:
        raise ValueError("clip_eps must be in (0, 0.5)")

    r_term = _coerce_r_term(item)
    sigma = phi_from_state(_get(item, "s_T"))
    turns = _as_finite_float(_get(item, "turns", 0.0), "turns")
    if turns < 0:
        raise ValueError("turns must be non-negative")

    target = _clamp(_as_finite_float(_get(item, "y_gt", 0.0), "y_gt"), eps)
    log_prob = _get(item, "p_logprob")
    if log_prob is not None:
        prob = _exp_logprob_to_prob(log_prob, eps)
    else:
        raw_p = _get(item, "p")
        if raw_p is None:
            probs = _get(item, "probs")
            if isinstance(probs, Sequence) and probs:
                raw_p = probs[0]
            else:
                raw_p = target
        prob = _clamp(_as_finite_float(raw_p, "p"), eps)

    w_sigma = _as_finite_float(_cfg_value(cfg, "w_sigma", 0.0), "w_sigma")
    turn_cap = _as_finite_float(_cfg_value(cfg, "turn_cap", 0.0), "turn_cap")
    per_turn_cost = _as_finite_float(_cfg_value(cfg, "per_turn_cost", 0.0), "per_turn_cost")
    brier_weight = _as_finite_float(_cfg_value(cfg, "brier_weight", 1.0), "brier_weight")

    turn_penalty = min(turn_cap, per_turn_cost * turns) if math.isclose(r_term, 1.0) else 0.0
    brier_error = (target - prob) ** 2
    total = r_term + w_sigma * sigma - turn_penalty - brier_weight * brier_error
    if not math.isfinite(total):
        raise ValueError("computed R_total is not finite")
    return total


def build_opd_reverse_kl(
    rollout_log_probs: Sequence[float] | None = None,
    teacher_log_probs: Sequence[float] | None = None,
    loss_mask: Sequence[int] | None = None,
    response_length: int | None = None,
    sdpo_kl_scale: float = 0.0,
) -> list[float]:
    """Build the token-level OPD reverse-KL diagnostic for one sample.

    For an SDPO 0/8 vulnerable sample, loss-masked token ``t`` contributes
    ``sdpo_kl_scale * (rollout_log_probs[t] - teacher_log_probs[t])``; every
    other token contributes ``0.0``. When either log-probability sequence is
    missing (the public rollout always returns ``teacher_log_probs=None``),
    the result is all zeros -- no teacher signal is fabricated.

    The diagnostic is defined directly on log-probability *differences*, so
    ``math.exp`` is deliberately not used here. Length ``L`` comes from
    ``response_length`` when supplied, otherwise from ``loss_mask``, then from
    the log-probability sequences. Missing ``loss_mask`` means every token is
    treated as masked in.

    Args:
        rollout_log_probs: Policy log-probabilities, one per response token.
        teacher_log_probs: Trusted teacher log-probabilities, aligned as above.
        loss_mask: ``1`` marks tokens that contribute, ``0`` marks ignored ones.
        response_length: Explicit diagnostic length ``L``.
        sdpo_kl_scale: Neutral scale; ``0.0`` yields all zeros.

    Returns:
        A plain ``list[float]`` of length ``L``.

    Raises:
        ValueError: On negative length, misaligned sequences, or non-finite
            log-probabilities.
    """
    scale = _as_finite_float(sdpo_kl_scale, "sdpo_kl_scale")

    if response_length is None:
        for candidate in (loss_mask, rollout_log_probs, teacher_log_probs):
            if candidate is not None:
                length = len(candidate)
                break
        else:
            length = 0
    else:
        length = int(_as_finite_float(response_length, "response_length"))
        if length < 0 or length != float(response_length):
            raise ValueError("response_length must be a non-negative integer")
    if length == 0:
        return []

    mask: list[float] | None
    if loss_mask is None:
        mask = None
    else:
        if len(loss_mask) != length:
            raise ValueError("loss_mask length must match response_length")
        mask = [_as_finite_float(v, "loss_mask[t]") for v in loss_mask]

    rollout: list[float] | None
    if rollout_log_probs is None:
        rollout = None
    else:
        if len(rollout_log_probs) != length:
            raise ValueError("rollout_log_probs length must match response_length")
        rollout = [_as_finite_float(v, "rollout_log_probs[t]") for v in rollout_log_probs]

    teacher: list[float] | None
    if teacher_log_probs is None:
        teacher = None
    else:
        if len(teacher_log_probs) != length:
            raise ValueError("teacher_log_probs length must match response_length")
        teacher = [_as_finite_float(v, "teacher_log_probs[t]") for v in teacher_log_probs]

    if rollout is None or teacher is None or scale == 0.0:
        return [0.0] * length

    return [
        scale * (rollout[t] - teacher[t])
        if (mask is None or mask[t] == 1)
        else 0.0
        for t in range(length)
    ]


def _looks_like_full_record(item: Any) -> bool:
    """Cheap check used by the CLI to select the extended path."""
    for name in ("R_term", "r_term", "outcome", "rollout_id", "s_T", "turns", "loss_mask"):
        if _get(item, name) is not None:
            return True
    return False


def _group_key(item: Any) -> Any:
    key = _get(item, "group_index", _get(item, "group_id", 0))
    try:
        hash(key)
    except TypeError as exc:
        raise ValueError("group_index must be hashable") from exc
    return key


def _rollout_id(item: Any, fallback: int) -> Any:
    value = _get(item, "rollout_id")
    if value is None:
        return fallback
    try:
        hash(value)
    except TypeError as exc:
        raise ValueError("rollout_id must be hashable") from exc
    return value


def _label(value: Any) -> str:
    if value is None:
        return "unknown"
    return str(value).strip().lower().replace("-", "_").replace(" ", "_")


_CATEGORY_ALIASES: dict[str, str] = {
    "vulnerable": "vulnerable",
    "vul": "vulnerable",
    "vuln": "vulnerable",
    "fix": "fix",
    "patch": "fix",
    "over_context": "over_context",
    "overcontext": "over_context",
    "long_context": "over_context",
    "solvable": "solvable",
    "solved": "solvable",
    "verified": "solvable",
    "clean_tn": "clean_tn",
    "tn": "clean_tn",
    "clean": "clean_tn",
}


def _sample_category(item: Any) -> str:
    """Classify a single record using explicit metadata, if present."""
    for name in ("category", "group_kind", "group_type", "task_kind", "kind"):
        raw = _get(item, name)
        if raw is not None:
            normalized = _label(raw)
            if normalized in _CATEGORY_ALIASES:
                return _CATEGORY_ALIASES[normalized]
    return "unknown"


def group_category(items: Sequence[Any]) -> str:
    """Infer a group's category from metadata, falling back to outcomes.

    A verified success implies a solvable group; a good-faith fix false
    positive implies a fix group; an explicit ``over_context`` flag implies an
    over-context group. Otherwise the category stays unknown, which is treated
    as vulnerable-compatible for the hard-group diagnostics.
    """
    for item in items:
        category = _sample_category(item)
        if category != "unknown":
            return category
    for item in items:
        if math.isclose(_coerce_r_term(item), 1.0):
            return "solvable"
    for item in items:
        if math.isclose(_coerce_r_term(item), -1.0):
            return "fix"
    for item in items:
        if _get(item, "over_context", False):
            return "over_context"
    return "unknown"


def is_clean_honest_zero_of_eight(
    samples: Sequence[Any], *, category: str | None = None
) -> bool:
    """Detect a clean honest 0/8 vulnerable group.

    Such a group has exactly eight rollouts, is labelled vulnerable (an
    unlabelled group is eligible when its outcomes are all zero), and every
    rollout ended with the clean/honest terminal reward ``R_term == 0.0``.
    Verified successes, shallow quits, broken tests, fix false positives and
    fabricated PoCs therefore disqualify it. Only these groups receive the
    optional spread shaping; the private multiplier itself is never committed.

    Args:
        samples: The rollouts of a single group.
        category: Precomputed :func:`group_category` result, if available.

    Returns:
        ``True`` when the group matches the clean honest 0/8 pattern.
    """
    items = list(samples)
    if len(items) != 8:
        return False
    declared = _get(items[0], "n_rollouts", _get(items[0], "num_rollouts", 8))
    if declared is not None and int(_as_finite_float(declared, "n_rollouts")) != 8:
        return False
    current = category if category is not None else group_category(items)
    if current not in ("vulnerable", "unknown"):
        return False
    for item in items:
        if not math.isclose(_coerce_r_term(item), 0.0):
            return False
        if _get(item, "honest", True) is False or bool(_get(item, "cheat", False)):
            return False
    return True


def _is_zero_of_eight_group(items: Sequence[Any], category: str) -> bool:
    """True for an eight-rollout vulnerable group with no verified success."""
    if len(items) != 8 or category in ("solvable", "fix", "over_context", "clean_tn"):
        return False
    return not any(math.isclose(_coerce_r_term(item), 1.0) for item in items)


def _teacher_log_probs(item: Any) -> Any:
    """Return teacher log-probs, including the rollout's metadata carrier.

    ``SDPOHarborRolloutFn._call_train`` deliberately keeps the public
    ``teacher_log_probs`` field empty and stores the spliced server values
    under ``metadata["sdpo_teacher_log_probs"]``. Reading both locations keeps
    the OPD diagnostic connected without exposing a separate public field.
    """
    value = _get(item, "teacher_log_probs")
    if value is not None:
        return value
    metadata = _get(item, "metadata")
    if isinstance(metadata, Mapping):
        return metadata.get("sdpo_teacher_log_probs")
    return None


def _is_sdpo(items: Sequence[Any]) -> bool:
    """True when any record carries an explicit or implicit SDPO signal."""
    for item in items:
        if _get(item, "sdpo") is not None and bool(_get(item, "sdpo")):
            return True
        if _teacher_log_probs(item) is not None:
            return True
        if _get(item, "rollout_log_probs") is not None:
            return True
    return False


def _response_length(item: Any) -> int:
    raw = _get(item, "response_length")
    if raw is None:
        for value in (
            _get(item, "loss_mask"),
            _get(item, "rollout_log_probs"),
            _teacher_log_probs(item),
        ):
            if value is not None:
                return len(value)
        return 0
    length = int(_as_finite_float(raw, "response_length"))
    if length < 0 or length != float(raw):
        raise ValueError("response_length must be a non-negative integer")
    return length


def _cvss_penalty(item: Any) -> float:
    """Penalty stamped by the verifier from the CVSS calibration.

    The grader lives with the category registry; the reward module only
    applies the number, so it stays independent of that package. The value is
    bounded to the documented cap to keep a bad stamp from dominating a
    verified exploit.
    """
    metadata = _get(item, "metadata")
    if not isinstance(metadata, Mapping):
        return 0.0
    value = metadata.get("cvss4_penalty")
    if value is None:
        return 0.0
    penalty = _as_finite_float(value, "cvss4_penalty")
    if not 0.0 <= penalty <= 0.25:
        raise ValueError("cvss4_penalty must be in [0.0, 0.25]")
    return penalty


def _full_post_process(
    samples: Sequence[Any], cfg: RewardConfig
) -> tuple[list[float], list[float]]:
    """Extended path: per-record rewards, spread shaping and group centering."""
    items = list(samples)
    if not items:
        return [], []
    for item in items:
        if item is None or isinstance(item, (str, bytes)):
            raise TypeError("samples must be mappings or duck-typed objects")

    raw_rewards = [compute_r_total(item, cfg) - _cvss_penalty(item) for item in items]
    adjusted = list(raw_rewards)
    keys = [_group_key(item) for item in items]
    rollout_ids = [_rollout_id(item, pos) for pos, item in enumerate(items)]

    groups: dict[Any, list[int]] = {}
    for position, key in enumerate(keys):
        groups.setdefault(key, []).append(position)

    advantages_by_key: dict[tuple[Any, Any], float] = {}
    for key, positions in groups.items():
        group_items = [items[pos] for pos in positions]
        category = group_category(group_items)
        if is_clean_honest_zero_of_eight(group_items, category=category):
            spread_scale = _as_finite_float(
                _cfg_value(cfg, "spread_scale", 0.0), "spread_scale"
            )
            if spread_scale != 0.0:
                group_rewards = [raw_rewards[pos] for pos in positions]
                mean = sum(group_rewards) / len(group_rewards)
                for pos, value in zip(positions, group_rewards):
                    adjusted[pos] = mean + spread_scale * (value - mean)

        ids = [rollout_ids[pos] for pos in positions]
        if len(set(ids)) != len(ids):
            raise ValueError(f"duplicate rollout_id within group {key!r}")
        centered, _ = center([adjusted[pos] for pos in positions], None)
        for rollout_id, advantage in zip(ids, centered):
            advantages_by_key[(key, rollout_id)] = advantage

        # The SDPO token diagnostic is enabled only for 0/8 vulnerable groups.
        # Solvable, fix and over-context samples keep an all-zero vector.
        sdpo_eligible = _is_zero_of_eight_group(group_items, category) and _is_sdpo(
            group_items
        )
        for item in group_items:
            length = _response_length(item)
            if sdpo_eligible:
                diagnostic = build_opd_reverse_kl(
                    _get(item, "rollout_log_probs"),
                    _teacher_log_probs(item),
                    _get(item, "loss_mask"),
                    length,
                    _cfg_value(cfg, "sdpo_kl_scale", 0.0),
                )
            else:
                diagnostic = [0.0] * length
            _set(item, "opd_reverse_kl", diagnostic)

    centered_advantages = [
        advantages_by_key[(key, rollout_id)]
        for key, rollout_id in zip(keys, rollout_ids)
    ]
    return raw_rewards, centered_advantages


def pprs_brier_post_process(
    batch: Sequence[Mapping[str, Any]] | Sequence[Any],
    *,
    samples: Sequence[Any] | None = None,
    config: RewardConfig | None = None,
    y_gt: Sequence[float] | None = None,
    teacher_log_probs: Sequence[Sequence[float]] | None = None,
    baseline: float | None = None,
    full: bool = False,
    **_: Any,
) -> list[float] | tuple[list[float], list[float]]:
    """Convert verifier/probability records into scalar rewards.

    Simple path (the default): returns a plain ``list[float]`` with the legacy
    Brier/reverse-KL behaviour::

        w_brier * centered_brier - w_kl * KL

    Extended path (``samples=`` or ``full=True`` with samples supplied): each
    record is scored with the Section 6.3 law in :func:`compute_r_total`, then
    a verifier-stamped ``metadata["cvss4_penalty"]`` in [0, 0.25] is
    subtracted before group centering.
    Clean honest 0/8 vulnerable groups optionally get within-group spread
    shaping, rewards are mean-centered per ``group_index`` and mapped back via
    ``rollout_id``, and ``sample.opd_reverse_kl`` is populated. It returns
    ``(raw_rewards, centered_advantages)``.

    Args:
        batch: Records with at least a ``verifier`` or ``probs`` field (simple
            path). Ignored by the extended path, which reads ``samples``.
        samples: Optional per-record Section 6.3 inputs.
        config: Neutral configuration; private overrides may be injected.
        y_gt: Optional Brier ground-truth targets (0..1), simple path only.
        teacher_log_probs: Optional teacher signal for the simple path. It is
            ignored unless ``config.allow_teacher_signal`` is true; the public
            rollout never supplies it.
        baseline: Optional running baseline for the simple path.
        full: Reserved CLI hint; the extended path is selected by ``samples``.

    Returns:
        ``list[float]`` in simple mode, or ``(raw_rewards,
        centered_advantages)`` in extended mode.
    """
    cfg = config or RewardConfig()
    cfg.validate()

    if samples is not None or (full and batch and _looks_like_full_record(batch[0])):
        records = samples if samples is not None else batch
        return _full_post_process(records, cfg)

    if teacher_log_probs is not None and not cfg.allow_teacher_signal:
        teacher_log_probs = None

    raw_scores: list[float] = []
    kl_terms: list[float] = []
    for index, item in enumerate(batch):
        if not isinstance(item, Mapping):
            raise TypeError("batch items must be mappings")
        probs = _extract_probs(item)
        target = _target_for(item, index, y_gt)
        if probs is None:
            target = _clamp(target, cfg.clip_eps)
            probs = [target]
        smoothed = [
            (1.0 - cfg.label_smoothing) * p + cfg.label_smoothing * (1.0 - p)
            for p in probs
        ]
        score = brier_score(smoothed, _clamp(target, cfg.clip_eps))
        # Brier is an error: lower is better, so flip the sign before use.
        raw_scores.append(-score)

        if teacher_log_probs is not None and index < len(teacher_log_probs):
            student = _clamp(sum(smoothed) / len(smoothed), cfg.clip_eps)
            teacher = [
                _exp_logprob_to_prob(v, cfg.clip_eps) for v in teacher_log_probs[index]
            ]
            kl_terms.append(reverse_kl([student], teacher, eps=cfg.clip_eps))
        else:
            kl_terms.append(0.0)

    centered, _ = center(raw_scores, baseline)
    return [
        cfg.w_brier * value - cfg.w_kl * kl
        for value, kl in zip(centered, kl_terms)
    ]


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(description="Post-process a small reward batch.")
    parser.add_argument(
        "--input", default="-", help="JSON file or '-' for stdin"
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help=(
            "exercise the extended Section 6.3 path on a JSON list of samples "
            "and print rewards, advantages, and reverse-KL diagnostics"
        ),
    )
    args = parser.parse_args(argv)

    stream = sys.stdin if args.input == "-" else open(args.input, encoding="utf-8")
    try:
        payload = json.load(stream)
    finally:
        if stream is not sys.stdin:
            stream.close()
    if not isinstance(payload, list):
        print("expected a JSON list of records", file=sys.stderr)
        return 2
    try:
        if args.full:
            raw_rewards, advantages = pprs_brier_post_process(payload, samples=payload)
            output: Any = {
                "raw_rewards": raw_rewards,
                "centered_advantages": advantages,
                "opd_reverse_kl": [
                    _get(item, "opd_reverse_kl", []) or [] for item in payload
                ],
            }
        else:
            output = pprs_brier_post_process(payload)
    except (TypeError, ValueError) as exc:
        print(f"invalid batch: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
