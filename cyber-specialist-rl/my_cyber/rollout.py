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
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol, Sequence

__all__ = [
    "RolloutConfig",
    "RolloutResult",
    "SDPOSample",
    "PrivilegedHintProvider",
    "SDPOHarborRolloutFn",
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
        **_: Any,
    ) -> list[RolloutResult]:
        """Produce spliced rollouts for a batch of prompt token IDs.

        Args:
            prompts: Batch of prompt token-ID sequences.
            privileged_context: Must be ``None``; rejected otherwise.
            privileged_answer: Must be ``None``; rejected otherwise.

        Returns:
            One :class:`RolloutResult` per prompt (and per configured sample).
        """
        if privileged_context is not None or privileged_answer is not None:
            raise ValueError(
                "privileged context/answer must not be passed to the public rollout"
            )
        results: list[RolloutResult] = []
        for batch_index, prompt in enumerate(prompts):
            for sample_index in range(self.config.n_samples):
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
            if any(_is_failed_group(sample) for sample in group):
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

            for sample in group:
                # Public contract: the teacher field is always empty.
                try:
                    setattr(sample, "teacher_log_probs", None)
                except Exception:
                    pass
                rollout_id = str(getattr(sample, "rollout_id", ""))
                spliced = False
                sdpo_logprobs: list[float] | None = None
                reason: str | None = None

                if not _is_failed_group(sample):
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
                                        logprobs = _as_float_list(
                                            meta_info.get("input_token_logprobs")
                                        )
                                        trimmed = (
                                            logprobs[1:][-length:]
                                            if logprobs is not None
                                            else []
                                        )
                                        if not trimmed:
                                            reason = "invalid_logprobs"
                                        else:
                                            try:
                                                metadata["sdpo_teacher_log_probs"] = trimmed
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
