"""Harbor rollout entry points that Miles loads as ``common.harbor_rollout``.

Two hooks from the launch contract live here:

``--custom-rm-path common.harbor_rollout.reward_func``
    One sample's scalar reward. The law is the public Section 6.1 form in
    :func:`trainer.rewards.compute_r_total`; tuned coefficients and the Brier
    threshold stay private and arrive through ``CYBER_REWARD_*`` overrides.

``--dynamic-sampling-filter-path common.harbor_rollout.check_no_infra_failure``
    The dynamic-sampling filter. Miles drops a sample when the filter returns
    ``True``, so this predicate answers *"did this rollout fail for
    infrastructure reasons"* and never *"did this rollout score zero"*.

An infrastructure failure is an explicit transport error, an HTTP 5xx, a
timeout, an exhausted retry budget, or a session-server error. A genuine
zero-reward rollout stays in the batch: learning from it is the point of the
run, and dropping it would bias every gradient toward easy tasks.

The module reads statistics about a rollout, never its content. It imports no
network client and opens no socket.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping

try:  # pragma: no cover - exercised by the installed package
    from trainer.rewards import RewardConfig, compute_r_total
except Exception:  # pragma: no cover - rl/-only import fallback
    _path = Path(__file__).resolve().parents[1] / "trainer" / "rewards.py"
    _spec = importlib.util.spec_from_file_location("_morales_common_trainer_rewards", _path)
    _mod = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
    sys.modules[_spec.name] = _mod  # type: ignore[union-attr]
    _spec.loader.exec_module(_mod)  # type: ignore[union-attr]
    RewardConfig = _mod.RewardConfig  # type: ignore[attr-defined]
    compute_r_total = _mod.compute_r_total  # type: ignore[attr-defined]

__all__ = [
    "INFRA_FAILURE_KEYS",
    "is_infra_failure",
    "infra_failure_reason",
    "is_infra_exception",
    "reward_func",
    "check_no_infra_failure",
    "filter_infra_failures",
]

# Explicit failure markers a rollout record may carry, either at the top level
# or inside ``metadata``. A true flag, a non-empty message, or a positive count
# all mean the same thing: the attempt never reached the verifier.
INFRA_FAILURE_KEYS = (
    "infra_failure",
    "infra_error",
    "transport_error",
    "session_error",
    "timed_out",
    "attempts_exhausted",
)

_STATUS_KEYS = ("http_status", "status_code", "status")


def _raw(record: Any, name: str) -> Any:
    if isinstance(record, Mapping):
        return record.get(name)
    return getattr(record, name, None)


def _metadata(record: Any) -> Mapping[str, Any]:
    meta = _raw(record, "metadata")
    return meta if isinstance(meta, Mapping) else {}


def _field(record: Any, name: str, default: Any = None) -> Any:
    value = _raw(record, name)
    if value is None:
        value = _metadata(record).get(name)
    return default if value is None else value


def _http_status(record: Any) -> int | None:
    """Return an integer HTTP status, ignoring strings and booleans."""
    for key in _STATUS_KEYS:
        value = _field(record, key)
        if isinstance(value, bool) or not isinstance(value, int):
            continue
        return value
    return None


def is_infra_failure(record: Any) -> bool:
    """True when ``record`` failed for infrastructure reasons.

    Transport faults, HTTP 5xx, timeouts, and exhausted retries qualify. A
    verified zero (an honest but unsuccessful attempt) does not.
    """
    if record is None:
        return False
    for key in INFRA_FAILURE_KEYS:
        value = _field(record, key)
        if value is True:
            return True
        if isinstance(value, str) and value.strip():
            return True
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
            return True
    status = _http_status(record)
    return status is not None and status >= 500


def infra_failure_reason(record: Any) -> str:
    """Return a short, content-free label for an infrastructure failure."""
    status = _http_status(record)
    if status is not None and status >= 500:
        return f"http {status}"
    for key in INFRA_FAILURE_KEYS:
        value = _field(record, key)
        if value is True or (isinstance(value, str) and value.strip()):
            return "timeout" if key == "timed_out" else key.replace("_", " ")
    return "" if not is_infra_failure(record) else "infra failure"


def is_infra_exception(exc: BaseException) -> bool:
    """True when an exception describes an infrastructure fault.

    A ``SessionServerError`` for a 5xx, a timeout, or a refused connection is
    infrastructure; a ``ValueError`` from malformed arguments is a bug and is
    left to propagate.
    """
    if isinstance(exc, (TimeoutError, ConnectionError, asyncio.TimeoutError)):
        return True
    status = getattr(exc, "status_code", None)
    if status is None:
        status = getattr(exc, "status", None)
    try:
        if int(status) >= 500:  # type: ignore[arg-type]
            return True
    except (TypeError, ValueError):
        pass
    text = str(exc).lower()
    return (
        text.startswith("http 5")
        or "timed out" in text
        or "timeout" in text
        or "connection refused" in text
        or "connection reset" in text
    )


def _select_record(args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> Any:
    """Pick the rollout record out of either supported call shape.

    Miles passes custom reward functions as ``reward_func(record)`` or as
    ``reward_func(args, record)``. The last positional argument that looks like
    a record wins; ``sample=``, ``record=``, and ``item=`` are keyword aliases.
    """
    for key in ("sample", "record", "item"):
        if key in kwargs:
            return kwargs[key]
    for candidate in reversed(args):
        if isinstance(candidate, Mapping):
            return candidate
        if hasattr(candidate, "R_term") or hasattr(candidate, "metadata"):
            return candidate
    return None


def reward_func(*args: Any, cfg: Any = None, **kwargs: Any) -> float:
    """Return one rollout's scalar reward (``--custom-rm-path``).

    The record must already carry its verifier outcome (``R_term``, or a
    ``stage_gate_pair`` for a linked vul/fix pair). This function never derives
    an outcome from task content, and it never sees a patch or a hint.

    Infrastructure failures return ``0.0`` rather than a penalty: the dynamic
    sampling filter removes those samples, and a dropped connection is not a
    policy error worth teaching.

    Args:
        *args: One positional record, or ``(args, record)`` in Miles order.
        cfg: Optional :class:`trainer.rewards.RewardConfig`. Neutral defaults
            are used when omitted.
        **kwargs: ``sample=`` / ``record=`` / ``item=`` alias for the record.

    Returns:
        The finite scalar ``R_total`` for the record.

    Raises:
        TypeError: When no rollout record is supplied.
        ValueError: When the record's reward fields are missing or invalid.
    """
    record = _select_record(args, kwargs)
    if record is None:
        raise TypeError("reward_func requires a rollout record or sample=")
    if is_infra_failure(record):
        return 0.0
    return float(compute_r_total(record, cfg if cfg is not None else RewardConfig()))


def check_no_infra_failure(sample: Any) -> bool:
    """Dynamic-sampling filter: ``True`` drops ``sample`` (infra failure).

    Miles treats a true return as "filter this sample out and refill the
    group". The predicate therefore answers the negative of its name: the
    sample is dropped when it has no usable outcome because the infrastructure
    failed, not when the model performed badly.
    """
    return is_infra_failure(sample)


def filter_infra_failures(samples: Iterable[Any]) -> list[Any]:
    """Return the samples that reached the verifier, preserving their order."""
    return [sample for sample in samples if not is_infra_failure(sample)]
