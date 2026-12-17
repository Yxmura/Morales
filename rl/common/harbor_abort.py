"""Custom generate hook that Miles loads as ``common.harbor_abort``.

``--custom-generate-function-path common.harbor_abort.generate`` wraps the
rollout provider that talks to the Harbor session server. Three outcomes are
distinguished, and only one of them is silent:

- the provider returns usable rollouts -> they are returned unchanged;
- the provider raises a transport fault, a 5xx, or a timeout -> an
  :class:`InfraAbort` carries the reason up to the rollout loop, which refills
  the group;
- the provider returns nothing -> ``InfraAbort("empty rollout")``. An empty
  generation is the failure mode this module exists to prevent: it scores as a
  zero and teaches the policy that the environment is unsolvable.

A non-infrastructure exception is re-raised untouched, so argument bugs stay
visible instead of being mislabelled as infrastructure noise.

No provider is bundled. The public default raises, and a private run registers
its own callable with :func:`register_provider`.
"""

from __future__ import annotations

import inspect
from typing import Any, Mapping, Sequence

from common.harbor_rollout import (
    infra_failure_reason,
    is_infra_exception,
    is_infra_failure,
)

__all__ = [
    "InfraAbort",
    "generate",
    "register_provider",
    "get_provider",
    "clear_provider",
]


class InfraAbort(RuntimeError):
    """Raised when a rollout group cannot be scored because infrastructure failed.

    Attributes:
        reason: Short content-free label, for example ``"timeout"`` or
            ``"http 502"``.
        detail: Optional second line, typically the provider class name.
    """

    def __init__(self, reason: str, detail: str = "") -> None:
        text = reason if not detail else f"{reason} ({detail})"
        super().__init__(text)
        self.reason = reason
        self.detail = detail


_PROVIDER: Any = None


def register_provider(provider: Any) -> Any:
    """Install the rollout provider. Returns it so it can be used as a decorator."""
    if not callable(provider):
        raise TypeError("rollout provider must be callable")
    global _PROVIDER
    _PROVIDER = provider
    return provider


def get_provider() -> Any:
    """Return the registered provider, or ``None`` when none is installed."""
    return _PROVIDER


def clear_provider() -> None:
    """Remove the registered provider (tests and teardown)."""
    global _PROVIDER
    _PROVIDER = None


def _is_empty(result: Any) -> bool:
    if isinstance(result, (str, bytes, bytearray, Mapping)):
        return False
    if isinstance(result, Sequence):
        return len(result) == 0
    return False


def _failed_member(result: Any) -> Any:
    """Return the failed record inside a batch, or ``None`` when all are clean."""
    if isinstance(result, (str, bytes, bytearray, Mapping)):
        return result if is_infra_failure(result) else None
    if isinstance(result, Sequence):
        for member in result:
            if is_infra_failure(member):
                return member
    return None


async def generate(*args: Any, provider: Any = None, **kwargs: Any) -> Any:
    """Run the rollout provider and normalise its failure modes.

    Args:
        *args: Forwarded to the provider unchanged (Miles passes its own
            sampling arguments here).
        provider: Explicit provider for this call. Falls back to the one
            installed with :func:`register_provider`.
        **kwargs: Forwarded to the provider unchanged. The provider may be a
            coroutine function; it is awaited when it returns an awaitable.

    Returns:
        Whatever the provider returned, unchanged, but never an empty rollout
        group and never a record marked as an infrastructure failure.

    Raises:
        InfraAbort: No provider is registered, the provider raised an
            infrastructure fault, it returned an empty group, or it returned a
            record marked as failed.
        Exception: Any other provider exception, re-raised untouched.
    """
    impl = provider if provider is not None else _PROVIDER
    if impl is None:
        raise InfraAbort(
            "no rollout provider registered",
            "call common.harbor_abort.register_provider() from the private launcher",
        )
    try:
        result = impl(*args, **kwargs)
        if inspect.isawaitable(result):
            result = await result
    except InfraAbort:
        raise
    except Exception as exc:
        if is_infra_exception(exc):
            raise InfraAbort(
                str(exc) or "infrastructure failure", exc.__class__.__name__
            ) from exc
        raise

    if _is_empty(result):
        raise InfraAbort("empty rollout", "provider returned no samples")
    failed = _failed_member(result)
    if failed is not None:
        raise InfraAbort(
            infra_failure_reason(failed) or "infra failure",
            "provider returned a failed record",
        )
    return result
