"""SDPO Harbor rollout function scaffold.

This module implements *token-ID splicing* for rollouts and explicitly returns
``teacher_log_probs=None``. It contains no model, no privileged answer path, and
no attack trajectory. A live caller may inject a sampler; the default sampler
is deterministic and model-free so the public code is runnable and auditable.

The SDPO training path (:meth:`SDPOHarborRolloutFn._call_train`) accepts hint
token IDs only from an injected :class:`PrivilegedHintProvider`. The default
provider returns ``None``; no privileged text, patch, writeup, or weight is
ever stored in this module.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, Sequence

__all__ = [
    "RolloutConfig",
    "RolloutResult",
    "SDPOSample",
    "PrivilegedHintProvider",
    "SDPOHarborRolloutFn",
    "plan_pilot_commit",
    "inverse_acceptance_weight",
    "InverseAcceptanceController",
    "FOCALRL_STEPS",
    "focalrl_is_step",
    "score_pivotal_rollouts",
    "select_pivotal_snapshot",
    "plan_focal_recovery",
    "restore_pivotal_snapshots",
]


class Sampler(Protocol):
    """Callable returning token IDs for a prompt."""

    def __call__(
        self, prompt_ids: Sequence[int], *, max_new_tokens: int, seed: int
    ) -> list[int]: ...


class PrivilegedHintProvider(Protocol):
    """Async source of Tier-2 hint token IDs for a failed rollout group.

    Implementations are private and must be injected by a trusted caller at
    construction time. Returning ``None`` (or any malformed value) simply means
    no hint is available for that group.
    """

    async def __call__(
        self, group_index: str, prompt_ids: Sequence[int]
    ) -> list[int] | None: ...


async def _no_privileged_hints(
    group_index: str, prompt_ids: Sequence[int]
) -> list[int] | None:
    """Default hint provider: never reveals privileged material."""
    return None


@dataclass(frozen=True)
class RolloutConfig:
    """Neutral rollout settings. No tuned heuristic is stored here."""

    vocab_size: int = 129280
    max_new_tokens: int = 64
    separator_ids: tuple[int, ...] = field(default=(100001,))
    n_samples: int = 1
    seed: int = 0
    strip_privileged: bool = True
    generate_url: str = "http://127.0.0.1:31000/generate"
    sdpo_max_new_tokens: int = 0
    logprob_start_len: int = 0
    pilot_commit_mode: str = field(
        default_factory=lambda: os.environ.get("PILOT_COMMIT_MODE", "on").strip().lower()
    )
    pilot_g: int = 4
    full_g: int = 8
    oversampling_batch_size: int = 20
    inverse_acceptance_strength: float = 0.5
    focal_max_turns: int = 6

    def validate(self) -> None:
        if self.vocab_size <= 0:
            raise ValueError("vocab_size must be positive")
        if self.max_new_tokens < 0:
            raise ValueError("max_new_tokens must be non-negative")
        if self.n_samples < 1:
            raise ValueError("n_samples must be >= 1")
        for token in self.separator_ids:
            if not 0 <= token < self.vocab_size:
                raise ValueError(f"separator token {token} out of vocabulary range")
        if not isinstance(self.generate_url, str) or not self.generate_url:
            raise ValueError("generate_url must be a non-empty string")
        if self.sdpo_max_new_tokens < 0:
            raise ValueError("sdpo_max_new_tokens must be non-negative")
        if self.logprob_start_len < 0:
            raise ValueError("logprob_start_len must be non-negative")
        if self.pilot_commit_mode not in ("on", "off"):
            raise ValueError("pilot_commit_mode must be 'on' or 'off'")
        if self.pilot_g < 1 or self.full_g < self.pilot_g:
            raise ValueError("full_g must be >= pilot_g >= 1")
        if self.oversampling_batch_size < 1:
            raise ValueError("oversampling_batch_size must be positive")
        if self.inverse_acceptance_strength < 0:
            raise ValueError("inverse_acceptance_strength must be non-negative")
        if not 1 <= self.focal_max_turns <= 6:
            raise ValueError("focal_max_turns must be in [1, 6]")


@dataclass(frozen=True)
class RolloutResult:
    """A spliced rollout suitable for a policy-gradient trainer."""

    input_ids: tuple[int, ...]
    prompt_len: int
    labels: tuple[int, ...]
    teacher_log_probs: None = None
    sample_index: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "input_ids": list(self.input_ids),
            "prompt_len": self.prompt_len,
            "labels": list(self.labels),
            "teacher_log_probs": None,
            "sample_index": self.sample_index,
        }


@dataclass
class SDPOSample:
    """Duck-typed-friendly training sample consumed by ``_call_train``.

    External sample objects need not subclass this dataclass: every field is
    read with ``getattr(sample, name, default)``. ``teacher_log_probs`` is
    always forced to ``None``; teacher *log* probabilities from the server are
    stored only under ``metadata["sdpo_teacher_log_probs"]``.
    """

    group_index: str
    y_gt: float = 0.0
    passes: int = 0
    tokens: list[int] = field(default_factory=list)
    response_length: int = 0
    rollout_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    teacher_log_probs: None = None
    opd_reverse_kl: list[float] = field(default_factory=list)
    loss_mask: list[int] = field(default_factory=list)


def _as_int_list(value: Any) -> list[int] | None:
    """Coerce an int-like iterable to token IDs, or ``None`` if malformed."""
    if value is None or isinstance(value, (str, bytes, bytearray, dict)):
        return None
    try:
        iterator = iter(value)
    except TypeError:
        return None
    result: list[int] = []
    try:
        for item in iterator:
            if isinstance(item, bool):
                return None
            token = int(item)
            if token != item or token < 0:
                return None
            result.append(token)
    except (TypeError, ValueError, OverflowError):
        return None
    return result


def _as_float_list(value: Any) -> list[float] | None:
    """Coerce a numeric iterable to floats, or ``None`` if malformed."""
    if value is None or isinstance(value, (str, bytes, bytearray, dict)):
        return None
    try:
        iterator = iter(value)
    except TypeError:
        return None
    result: list[float] = []
    try:
        for item in iterator:
            if isinstance(item, bool):
                return None
            result.append(float(item))
    except (TypeError, ValueError, OverflowError):
        return None
    return result


def _is_failed_group(sample: Any) -> bool:
    """True when a sample belongs to a failed (``y_gt=1``, ``passes=0``) group."""
    try:
        return (
            float(getattr(sample, "y_gt", 0.0)) == 1.0
            and int(getattr(sample, "passes", -1)) == 0
        )
    except (TypeError, ValueError, OverflowError):
        return False


def _response_length_of(sample: Any) -> int | None:
    """Return a positive response length, or ``None`` when missing/invalid."""
    try:
        length = int(getattr(sample, "response_length", 0))
    except (TypeError, ValueError, OverflowError):
        return None
    return length if length > 0 else None


def _tokens_of(sample: Any) -> list[int] | None:
    """Return the sample's response token IDs, or ``None`` when malformed."""
    return _as_int_list(getattr(sample, "tokens", None))


def _prompt_ids_of(sample: Any, tokens: list[int], response_length: int) -> list[int]:
    """Resolve prompt token IDs for a provider call without leaking content."""
    candidates: list[Any] = []
    try:
        candidates.append(getattr(sample, "prompt_ids", None))
    except Exception:
        candidates.append(None)
    try:
        metadata = getattr(sample, "metadata", None)
        candidates.append(
            metadata.get("prompt_ids")
            if hasattr(metadata, "get")
            else None
        )
    except Exception:
        candidates.append(None)
    for candidate in candidates:
        parsed = _as_int_list(candidate)
        if parsed:
            return parsed
    return tokens[:-response_length] if response_length > 0 else tokens


async def _response_body(response: Any) -> Any:
    """Extract a JSON body from a transport response (sync or async ``json``)."""
    if isinstance(response, (dict, list)):
        return response
    json_method = getattr(response, "json", None)
    if not callable(json_method):
        return None
    try:
        body = json_method()
    except Exception:
        return None
    if hasattr(body, "__await__"):
        try:
            body = await body
        except Exception:
            return None
    return body


def plan_pilot_commit(
    pilot_passes: Mapping[str, int],
    *,
    mode: str = "on",
    pilot_g: int = 4,
    full_g: int = 8,
    oversampling_batch_size: int = 20,
    dynamic_group_ok: bool = True,
) -> dict[str, dict[str, Any]]:
    """Pilot-Commit group sizing.

    With ``mode="on"`` and dynamic sizing allowed: run ``G=4`` pilots,
    evict ``4/4`` easy groups, commit ``+4`` (total ``G=8``) only on
    ``1/4``-``3/4`` groups, and hold ``0/4`` groups at pilot size for SDPO /
    FocalRL handling. With ``mode="off"`` or ``dynamic_group_ok=False``
    (the smoke-test fallback), every group is fixed at ``G=8`` with
    ``--over-sampling-batch-size 20``.
    """
    if mode not in ("on", "off"):
        raise ValueError("mode must be 'on' or 'off'")
    plan: dict[str, dict[str, Any]] = {}
    for group_index, passes in pilot_passes.items():
        if isinstance(passes, bool) or not isinstance(passes, int):
            raise ValueError("pilot passes must be integers")
        if not 0 <= passes <= pilot_g:
            raise ValueError("pilot passes must be within [0, pilot_g]")
        if mode == "off" or not dynamic_group_ok:
            plan[str(group_index)] = {
                "target_g": full_g,
                "evicted": False,
                "committed": False,
                "oversampling_batch_size": oversampling_batch_size,
                "reason": "fixed_g8_fallback",
            }
        elif passes == pilot_g:
            plan[str(group_index)] = {
                "target_g": 0,
                "evicted": True,
                "committed": False,
                "oversampling_batch_size": oversampling_batch_size,
                "reason": "evict_easy_4_of_4",
            }
        elif passes >= 1:
            plan[str(group_index)] = {
                "target_g": full_g,
                "evicted": False,
                "committed": True,
                "oversampling_batch_size": oversampling_batch_size,
                "reason": "commit_plus_4",
            }
        else:
            plan[str(group_index)] = {
                "target_g": pilot_g,
                "evicted": False,
                "committed": False,
                "oversampling_batch_size": oversampling_batch_size,
                "reason": "hold_zero_for_sdpo_focalrl",
            }
    return plan


def inverse_acceptance_weight(base_weight: float, accept_count: int, *, strength: float = 0.5) -> float:
    """Divide a sampling weight by ``1 + strength * accept_count``."""
    if accept_count < 0:
        raise ValueError("accept_count must be non-negative")
    if strength < 0:
        raise ValueError("strength must be non-negative")
    return float(base_weight) / (1.0 + strength * float(accept_count))


class InverseAcceptanceController:
    """Per-task accept counters for inverse-acceptance sampling weights."""

    def __init__(self, *, strength: float = 0.5) -> None:
        if strength < 0:
            raise ValueError("strength must be non-negative")
        self.strength = float(strength)
        self.accept_counts: dict[str, int] = {}

    def record_accept(self, task_id: str) -> int:
        self.accept_counts[str(task_id)] = self.accept_counts.get(str(task_id), 0) + 1
        return self.accept_counts[str(task_id)]

    def weight(self, task_id: str, base_weight: float) -> float:
        return inverse_acceptance_weight(
            base_weight, self.accept_counts.get(str(task_id), 0), strength=self.strength
        )

    def weights(self, base_weights: Mapping[str, float]) -> dict[str, float]:
        return {str(k): self.weight(str(k), float(v)) for k, v in base_weights.items()}


FOCALRL_STEPS = (25, 45)


def focalrl_is_step(step: int) -> bool:
    """True only at the FocalRL pivotal-restore steps 25 and 45."""
    return int(step) in FOCALRL_STEPS


def _early_entropies(rollout: Any) -> list[float]:
    values = _get_rollout_field(rollout, "turn_entropies") or _get_rollout_field(
        rollout, "entropies"
    )
    parsed = _as_float_list(values) if values is not None else None
    return parsed or []


def _get_rollout_field(rollout: Any, name: str) -> Any:
    if isinstance(rollout, Mapping):
        return rollout.get(name)
    return getattr(rollout, name, None)


def _early_stage_score(rollout: Any) -> float:
    entropies = _early_entropies(rollout)
    if not entropies:
        return 0.0
    early = entropies[: max(1, len(entropies) // 2)]
    return sum(early) / len(early)


def score_pivotal_rollouts(rollouts: Sequence[Any], step: int) -> list[dict[str, Any]]:
    """Score ``0/4`` vul rollouts by early-stage (NAPO-style) entropy.

    Returns ``[]`` outside steps 25/45. Each entry carries aggregate numbers
    only; no container is touched here.
    """
    if not focalrl_is_step(step):
        return []
    scored: list[dict[str, Any]] = []
    for index, rollout in enumerate(rollouts):
        passes = _get_rollout_field(rollout, "passes")
        if passes is not None:
            try:
                if int(passes) != 0:
                    continue
            except (TypeError, ValueError):
                continue
        scored.append(
            {
                "_index": index,
                "rollout_id": str(_get_rollout_field(rollout, "rollout_id") or ""),
                "early_entropy": _early_stage_score(rollout),
            }
        )
    scored.sort(key=lambda row: (-row["early_entropy"], row["rollout_id"]))
    return scored


def select_pivotal_snapshot(rollout: Any) -> dict[str, Any]:
    """Pick the snapshot point right before the decisive (highest-entropy
    early) turn of one rollout."""
    entropies = _early_entropies(rollout)
    rollout_id = str(_get_rollout_field(rollout, "rollout_id") or "")
    if not entropies:
        return {"rollout_id": rollout_id, "turn": 0, "entropy": 0.0, "snapshot_id": f"{rollout_id}@turn0"}
    early = entropies[: max(1, len(entropies) // 2)]
    turn = max(range(len(early)), key=lambda i: early[i])
    return {
        "rollout_id": rollout_id,
        "turn": turn,
        "entropy": early[turn],
        "snapshot_id": f"{rollout_id}@turn{turn}",
    }


def plan_focal_recovery(
    rollouts: Sequence[Any],
    step: int,
    *,
    group_size: int = 4,
    max_turns: int = 6,
) -> list[dict[str, Any]]:
    """Bounded (``<=6`` turns) recovery-group plans for pivotal rollouts."""
    if not 1 <= max_turns <= 6:
        raise ValueError("recovery turns must be bounded to <= 6")
    if not focalrl_is_step(step):
        return []
    # Key by position, not rollout_id: missing/duplicate IDs must not
    # collapse distinct rollouts onto one snapshot.
    scored_idx = score_pivotal_rollouts(rollouts, step)
    plans: list[dict[str, Any]] = []
    for scored in scored_idx:
        snapshot = select_pivotal_snapshot(rollouts[scored["_index"]])
        plans.append(
            {
                "rollout_id": scored["rollout_id"],
                "snapshot_id": snapshot["snapshot_id"],
                "snapshot_turn": snapshot["turn"],
                "group_size": int(group_size),
                "max_turns": int(max_turns),
                "step": int(step),
            }
        )
    return plans


_TIER2_FAMILY_VALUES = frozenset({"web", "auth", "ssrf", "supply_chain"})
_TIER1_FAMILY_VALUES = frozenset({"white_box", "code"})


def _normalize_family_value(raw: Any) -> str:
    """Normalize a family given as enum, ``"TaskFamily.SSRF"`` or alias."""
    value = getattr(raw, "value", raw)
    text = str(value).strip().lower()
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    text = text.replace("-", "_").replace(" ", "_")
    aliases = {
        "whitebox": "white_box",
        "vuln": "code",
        "vulnerable": "code",
        "supplychain": "supply_chain",
    }
    return aliases.get(text, text)


def restore_pivotal_snapshots(
    plans: Sequence[Mapping[str, Any]],
    restore_fn: Any = None,
) -> list[dict[str, Any]]:
    """Execute FocalRL snapshot restores through an injected callable.

    ``restore_fn(snapshot_id, snapshot_turn)`` performs the private
    container snapshot/restore; it is never invoked implicitly. Without a
    callable every plan is reported unrestored. A raising restore is
    recorded per-plan (``restored=False``) and does not abort the batch.
    """
    executed: list[dict[str, Any]] = []
    for plan in plans:
        row = dict(plan)
        if restore_fn is None:
            row["restored"] = False
            row["restore_reason"] = "no_restore_fn"
        else:
            try:
                restore_fn(row.get("snapshot_id", ""), row.get("snapshot_turn", 0))
            except Exception as exc:  # container boundary: record, don't abort
                row["restored"] = False
                row["restore_reason"] = f"restore_error:{type(exc).__name__}"
            else:
                row["restored"] = True
                row["restore_reason"] = "restored"
        executed.append(row)
    return executed


def _teacher_tier_for_group(group: Sequence[Any]) -> tuple[str, str, bool]:
    """Return ``(tier, model_key, allowed)`` via the two-tier teacher policy.

    Tier 1 (V4.1-Flash-1214) covers code/white-box ``0/8`` misses lacking a
    patch; Tier 2 (``amazon/ergo-1.0``, OpenRouter only) is selected only for
    blind web/SSRF/supply-chain misses where both the student and Tier 1
    failed. Missing family metadata defaults to Tier 1 (legacy behaviour);
    policy errors fail closed for blind families and for unrecognized
    explicit families, and only fall back to Tier 1 for code/white-box.
    """
    sample = next((s for s in group if _is_failed_group(s)), group[0] if group else None)
    if sample is None:
        return "none", "", False
    metadata = getattr(sample, "metadata", None)
    meta: Mapping[str, Any] = metadata if isinstance(metadata, Mapping) else {}
    raw_family = meta.get("family") or getattr(sample, "family", None) or "code"
    family = _normalize_family_value(raw_family)
    blind_or_unknown = family not in _TIER1_FAMILY_VALUES
    try:
        passes = int(getattr(sample, "passes", 0))
    except (TypeError, ValueError):
        passes = 0
    try:
        attempts = int(meta.get("attempts") or len(group) or 8)
    except (TypeError, ValueError):
        attempts = len(group) or 8
    try:
        from .teacher_policy import EscalationSignal, TaskFamily, select_teacher
    except Exception:  # pragma: no cover - direct-module execution fallback
        try:
            from trainer.teacher_policy import EscalationSignal, TaskFamily, select_teacher  # type: ignore
        except Exception:
            if blind_or_unknown:
                return "none", "", False
            return "tier1", "deepseek-v4.1-flash-1017", True
    try:
        family_enum = TaskFamily(family)
    except ValueError:
        return "none", "", False
    try:
        # EscalationSignal rejects path-like task ids; group_index is an
        # internal grouping key, so fall back to a safe placeholder instead
        # of letting the exception downgrade the tier decision.
        task_id = str(getattr(sample, "group_index", "group") or "group")
        if any(c in task_id for c in "/\\\x00"):
            task_id = "group"
        signal = EscalationSignal(
            task_id=task_id,
            family=family_enum,
            passes=passes,
            attempts=attempts,
            has_writeup=bool(meta.get("has_writeup", False)),
            tier1_attempted=bool(meta.get("tier1_attempted", False)),
            tier1_passes=(
                int(meta["tier1_passes"]) if meta.get("tier1_passes") is not None else None
            ),
        )
        decision = select_teacher(signal)
    except Exception:
        if blind_or_unknown:
            return "none", "", False
        return "tier1", "deepseek-v4.1-flash-1017", True
    model_key = decision.model.key if decision.model is not None else ""
    return decision.tier.value, model_key, bool(decision.allowed)


class ModelFreeSampler:
    """Deterministic, model-free stand-in used by public dry runs.

    It hashes the prompt and emits in-vocabulary token IDs. It is not a policy
    and produces no meaningful behavior; its only purpose is to exercise the
    splicing logic without weights.
    """

    def __init__(self, vocab_size: int = 129280) -> None:
        if vocab_size <= 0:
            raise ValueError("vocab_size must be positive")
        self.vocab_size = vocab_size

    def __call__(
        self, prompt_ids: Sequence[int], *, max_new_tokens: int, seed: int
    ) -> list[int]:
        if max_new_tokens <= 0:
            return []
        material = b"|".join(str(t).encode() for t in prompt_ids) + f"|{seed}".encode()
        digest = hashlib.shake_256(material).digest(max_new_tokens)
        return [int(byte) % self.vocab_size for byte in digest]


class SDPOHarborRolloutFn:
    """Rollout function that splices prompt and completion token IDs.

    Privileged material is never accepted: passing ``privileged_context`` or
    ``privileged_answer`` raises. ``teacher_log_probs`` is always ``None`` in
    the returned result so no hidden teacher signal leaks from private data.
    A Tier-2 hint provider may only be injected at construction time.
    """

    def __init__(
        self,
        config: RolloutConfig | None = None,
        *,
        sampler: Sampler | None = None,
        privileged_hint_provider: PrivilegedHintProvider | None = None,
    ) -> None:
        self.config = config or RolloutConfig()
        self.config.validate()
        self.sampler: Sampler = sampler or ModelFreeSampler(self.config.vocab_size)
        self.privileged_hint_provider: PrivilegedHintProvider = (
            privileged_hint_provider
            if privileged_hint_provider is not None
            else _no_privileged_hints
        )
        self.inverse_acceptance = InverseAcceptanceController(
            strength=self.config.inverse_acceptance_strength
        )
        self.last_pilot_plan: dict[str, dict[str, Any]] = {}
        self.last_sampling_weights: dict[str, float] = {}

    def plan_pilot_commit(
        self, pilot_passes: Mapping[str, int], *, dynamic_group_ok: bool = True
    ) -> dict[str, dict[str, Any]]:
        """Pilot-Commit plan honouring ``PILOT_COMMIT_MODE`` and the fallback."""
        return plan_pilot_commit(
            pilot_passes,
            mode=self.config.pilot_commit_mode,
            pilot_g=self.config.pilot_g,
            full_g=self.config.full_g,
            oversampling_batch_size=self.config.oversampling_batch_size,
            dynamic_group_ok=dynamic_group_ok,
        )

    def sampling_weights(self, base_weights: Mapping[str, float]) -> dict[str, float]:
        """Inverse-acceptance adjusted task sampling weights."""
        return self.inverse_acceptance.weights(base_weights)

    def restore_focal_snapshots(
        self, rollouts: Sequence[Any], step: int, *, restore_fn: Any = None
    ) -> list[dict[str, Any]]:
        """Plan (steps 25/45 only) and restore FocalRL pivotal snapshots.

        ``restore_fn(snapshot_id, snapshot_turn)`` is the injected private
        container hook; without it plans are returned unrestored. Recovery
        groups are bounded by ``config.focal_max_turns`` (<=6).
        """
        plans = plan_focal_recovery(
            rollouts, step, max_turns=self.config.focal_max_turns
        )
        return restore_pivotal_snapshots(plans, restore_fn=restore_fn)

    def _splice(
        self, prompt_ids: Sequence[int], completion_ids: Sequence[int]
    ) -> tuple[tuple[int, ...], tuple[int, ...], int]:
        """Concatenate prompt, separator, and completion; mask prompt labels."""
        prompt = list(prompt_ids)
        if not all(0 <= t < self.config.vocab_size for t in prompt):
            raise ValueError("prompt contains out-of-vocabulary token IDs")
        completion = list(completion_ids)
        if not all(0 <= t < self.config.vocab_size for t in completion):
            raise ValueError("completion contains out-of-vocabulary token IDs")
        separator = list(self.config.separator_ids)
        input_ids = prompt + separator + completion
        labels = [-100] * (len(prompt) + len(separator)) + completion
        return tuple(input_ids), tuple(labels), len(prompt)

    async def __call__(
        self,
        prompts: Sequence[Sequence[int]],
        *,
        privileged_context: Any = None,
        privileged_answer: Any = None,
        group_ids: Sequence[str] | None = None,
        pilot_passes: Mapping[str, int] | None = None,
        dynamic_group_ok: bool = True,
        **_: Any,
    ) -> list[RolloutResult]:
        """Produce spliced rollouts for a batch of prompt token IDs.

        Args:
            prompts: Batch of prompt token-ID sequences.
            privileged_context: Must be ``None``; rejected otherwise.
            privileged_answer: Must be ``None``; rejected otherwise.
            group_ids: Optional per-prompt group key (defaults to the batch
                index as a string). Used for Pilot-Commit sizing and
                inverse-acceptance accounting.
            pilot_passes: Optional ``group -> pilot passes (0..pilot_g)``
                from a completed G=4 pilot phase. When given, group sizes
                follow :meth:`plan_pilot_commit`: 4/4 evicted (0 samples,
                accept recorded), 1/4-3/4 committed to full G, 0/4 held at
                pilot G. ``PILOT_COMMIT_MODE=off`` or
                ``dynamic_group_ok=False`` falls back to fixed full G.
            dynamic_group_ok: Smoke-test fallback switch; ``False`` forces
                the fixed-G8 fallback regardless of pilot results.

        Returns:
            One :class:`RolloutResult` per prompt (and per configured or
            pilot-planned sample). The last Pilot-Commit plan and adjusted
            sampling weights are exposed as ``last_pilot_plan`` /
            ``last_sampling_weights``.
        """
        if privileged_context is not None or privileged_answer is not None:
            raise ValueError(
                "privileged context/answer must not be passed to the public rollout"
            )
        self.last_pilot_plan: dict[str, dict[str, Any]] = {}
        self.last_sampling_weights: dict[str, float] = {}
        plan: dict[str, dict[str, Any]] = {}
        if pilot_passes is not None:
            plan = self.plan_pilot_commit(pilot_passes, dynamic_group_ok=dynamic_group_ok)
            self.last_pilot_plan = plan
            base_weights = {str(g): 1.0 for g in pilot_passes}
            for group_id, entry in plan.items():
                if entry.get("evicted"):
                    self.inverse_acceptance.record_accept(str(group_id))
            self.last_sampling_weights = self.inverse_acceptance.weights(base_weights)
        results: list[RolloutResult] = []
        for batch_index, prompt in enumerate(prompts):
            group_id = (
                str(group_ids[batch_index])
                if group_ids is not None and batch_index < len(group_ids)
                else str(batch_index)
            )
            if group_id in plan:
                sample_count = int(plan[group_id]["target_g"])
            else:
                sample_count = self.config.n_samples
            for sample_index in range(sample_count):
                seed = self.config.seed + batch_index * 31 + sample_index
                completion = self.sampler(
                    prompt,
                    max_new_tokens=self.config.max_new_tokens,
                    seed=seed,
                )
                input_ids, labels, prompt_len = self._splice(prompt, completion)
                results.append(
                    RolloutResult(
                        input_ids=input_ids,
                        prompt_len=prompt_len,
                        labels=labels,
                        teacher_log_probs=None,
                        sample_index=sample_index,
                    )
                )
        return results

    async def _post_generate(self, payload: dict[str, Any], *, transport: Any) -> Any:
        """POST the splicing payload, using ``httpx`` lazily when not injected."""
        if transport is None:
            import httpx  # Lazy optional dependency; only needed for live runs.

            async with httpx.AsyncClient() as client:
                response = await client.post(self.config.generate_url, json=payload)
                return await _response_body(response)
        result = transport.post(self.config.generate_url, json=payload)
        if hasattr(result, "__await__"):
            result = await result
        return await _response_body(result)

    async def _call_train(
        self,
        samples: Sequence[Any],
        *,
        privileged_hint_provider: PrivilegedHintProvider | None = None,
        transport: Any = None,
    ) -> list[dict[str, Any]]:
        """Prepare SDPO training rows from rollout samples.

        Samples are grouped by ``group_index`` (read via ``getattr`` so
        externally defined sample objects work). For groups where ``y_gt == 1``
        and ``passes == 0``, an injected provider may supply hint token IDs;
        those are spliced in front of the response tokens before a logprob
        request. Server logprobs are written to
        ``metadata["sdpo_teacher_log_probs"]`` only. ``teacher_log_probs`` is
        set to ``None`` on every sample and in every returned record.

        Missing or malformed fields cause the affected sample to be skipped
        without raising, including malformed results from a private provider.

        Args:
            samples: Samples exposing the :class:`SDPOSample` field names.
            privileged_hint_provider: Optional per-call provider override.
            transport: Optional async HTTP transport (injected in tests/live use).

        Returns:
            One status record per input sample.
        """
        provider = (
            privileged_hint_provider
            if privileged_hint_provider is not None
            else self.privileged_hint_provider
        )

        grouped: dict[str, list[Any]] = {}
        for sample in samples:
            try:
                key = str(getattr(sample, "group_index", ""))
            except Exception:
                key = ""
            grouped.setdefault(key, []).append(sample)

        records: list[dict[str, Any]] = []
        for group_index, group in grouped.items():
            hint_ids: list[int] | None = None
            hint_reason: str | None = None
            # Two-tier SDPO gating (grouped strictly by group_index; records
            # carry rollout_id): Tier 2 only where the teacher policy allows.
            teacher_tier, teacher_model, tier_allowed = _teacher_tier_for_group(group)
            if any(_is_failed_group(sample) for sample in group) and not tier_allowed:
                hint_reason = "tier_denied"
            elif any(_is_failed_group(sample) for sample in group):
                first = next(sample for sample in group if _is_failed_group(sample))
                length = _response_length_of(first)
                tokens = _tokens_of(first)
                prompt_ids = (
                    _prompt_ids_of(first, tokens, length)
                    if tokens is not None and length is not None
                    else []
                )
                try:
                    raw_hint = await provider(group_index, prompt_ids)
                except Exception:
                    raw_hint = None
                    hint_reason = "provider_error"
                if hint_reason is None:
                    hint_ids = _as_int_list(raw_hint) or None

            seen_rollout_ids: set[str] = set()
            for sample in group:
                # Public contract: the teacher field is always empty.
                try:
                    setattr(sample, "teacher_log_probs", None)
                except Exception:
                    pass
                rollout_id = str(getattr(sample, "rollout_id", ""))
                duplicate_rollout = bool(rollout_id) and rollout_id in seen_rollout_ids
                if rollout_id:
                    seen_rollout_ids.add(rollout_id)
                spliced = False
                sdpo_logprobs: list[float] | None = None
                reason: str | None = None

                if duplicate_rollout:
                    reason = "duplicate_rollout_id"
                elif not _is_failed_group(sample):
                    reason = "ineligible_group"
                elif hint_ids is None:
                    reason = hint_reason or "no_hint"
                else:
                    length = _response_length_of(sample)
                    tokens = _tokens_of(sample)
                    if length is None:
                        reason = "invalid_response_length"
                    elif tokens is None:
                        reason = "invalid_tokens"
                    elif len(tokens) < length:
                        reason = "response_tokens_shorter_than_length"
                    else:
                        metadata = getattr(sample, "metadata", None)
                        if not hasattr(metadata, "__setitem__"):
                            reason = "invalid_metadata"
                        else:
                            input_ids = hint_ids + tokens[-length:]
                            payload = {
                                "input_ids": input_ids,
                                "max_new_tokens": self.config.sdpo_max_new_tokens,
                                "return_logprob": True,
                                "logprob_start_len": self.config.logprob_start_len,
                            }
                            body: Any = None
                            try:
                                body = await self._post_generate(
                                    payload, transport=transport
                                )
                            except Exception:
                                reason = "transport_error"
                            if reason is None:
                                if not isinstance(body, dict):
                                    reason = "invalid_response"
                                else:
                                    meta_info = body.get("meta_info")
                                    if not isinstance(meta_info, dict):
                                        reason = "invalid_meta_info"
                                    else:
                                        raw_logprobs = meta_info.get("input_token_logprobs")
                                        # Skip the leading placeholder entry
                                        # (often None) before float conversion.
                                        if isinstance(raw_logprobs, (list, tuple)):
                                            raw_logprobs = list(raw_logprobs[1:])
                                        logprobs = _as_float_list(raw_logprobs)
                                        trimmed = (
                                            logprobs[-length:]
                                            if logprobs is not None
                                            else []
                                        )
                                        if not trimmed:
                                            reason = "invalid_logprobs"
                                        else:
                                            try:
                                                metadata["sdpo_teacher_log_probs"] = trimmed
                                                metadata["sdpo_teacher_tier"] = teacher_tier
                                                metadata["sdpo_teacher_model"] = teacher_model
                                            except Exception:
                                                reason = "invalid_metadata"
                                            else:
                                                spliced = True
                                                sdpo_logprobs = list(trimmed)

                records.append(
                    {
                        "group_index": group_index,
                        "rollout_id": rollout_id,
                        "spliced": spliced,
                        "status": "spliced" if spliced else "unchanged",
                        "reason": reason,
                        "teacher_log_probs": None,
                        "sdpo_teacher_log_probs": sdpo_logprobs,
                        "teacher_tier": teacher_tier if spliced else None,
                        "teacher_model": teacher_model if spliced else None,
                    }
                )
        return records


def main(argv: list[str] | None = None) -> int:
    import argparse
    import asyncio
    import json

    parser = argparse.ArgumentParser(description="Demonstrate token-ID splicing.")
    parser.add_argument("--prompt", default="1,2,3")
    parser.add_argument("--max-new-tokens", type=int, default=4)
    parser.add_argument(
        "--sdpo-demo",
        action="store_true",
        help="run _call_train with the default (None) hint provider; no splicing occurs",
    )
    args = parser.parse_args(argv)
    if args.sdpo_demo:
        async def _demo() -> list[dict[str, Any]]:
            fn = SDPOHarborRolloutFn()
            sample = SDPOSample(
                group_index="demo-group",
                y_gt=1.0,
                passes=0,
                tokens=[1, 2, 3, 4],
                response_length=2,
                rollout_id="demo-0",
                metadata={},
            )
            return await fn._call_train([sample])

        records = asyncio.run(_demo())
        print(json.dumps(records, indent=2))
        print(
            "SDPO demo: no privileged splicing occurred "
            "(default provider returns None)."
        )
        return 0
    prompt = [int(x) for x in args.prompt.split(",") if x.strip()]
    config = RolloutConfig(max_new_tokens=args.max_new_tokens)
    fn = SDPOHarborRolloutFn(config)
    results = asyncio.run(fn([prompt]))
    print(json.dumps([r.as_dict() for r in results], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
