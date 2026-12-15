"""Trace-level training-data conversion for Miles (custom loss inputs).

``convert_with_echo_masks(args, samples)`` is the Miles
``--custom-convert-samples-to-train-data-path`` hook. Per the Miles
customization contract it returns the standard train-data dict
(``tokens``, ``response_lengths``, ``rewards``, ``raw_reward``,
``truncated``, ``sample_indices``, ``loss_masks``, ``rollout_ids``) plus our
three trace-level fields. ``samples`` may be a flat list or Miles' grouped
``list[list[Sample]]``; groups are flattened. Mask/weight lists are
*response-aligned* (length ``response_length``), matching Miles'
``loss_masks`` convention.

Generated fields
----------------
``echo_obs_masks``
    ``1`` exclusively on concise (``<=384`` tokens) informative
    HTTP/ASan/pytest/compiler observations that appear immediately after an
    ``<expect>...</expect>`` causal prediction; ``0`` on turn-0 system
    prompts and verbose ``cmake``/``tar`` build logs. This is the restricted
    ECHO variant: the ECHO paper trains on all real terminal-output tokens
    (excluding scaffold/warnings) with ``lambda`` in the 0.01-0.05 band; the
    blueprint narrows the mask to informative post-prediction observations.
``action_fork_weights``
    ``1.5x`` on DSML tool-call tokens and the top-20% highest-entropy
    ``<think>`` tokens, ``0.5x`` on low-entropy think filler, normalized per
    sequence to mean ``1.0``. (High-entropy minority "forking tokens" are
    the decision points RLVR updates primarily act on.)
``rltl_insight_masks``
    ``1`` on the (at most two-sentence) RLTL;DR root-cause insight span of
    unlocked ``0/8`` tasks; all-zero everywhere else. Insights are never
    fabricated: no insight text in the record means no mask. (In RLTL;DR
    the policy writes a short insight after each failure, later attempts
    are conditioned on accumulated insights, and backprop on the insight
    tokens internalizes the task->insight mapping.)

Segment input (preferred): ``segments`` is a list of mappings with
``start``/``end`` offsets and a ``kind`` among ``system``, ``expect``,
``think``, ``tool_call``, ``observation``, ``build_log``, ``insight``.
Offsets may be full-sequence or response coordinates; the coordinate system
is decided per sample (full iff any end exceeds the response length) and
applied to every segment. Text input: when token IDs are absent the text is
tokenized on whitespace words (a deterministic proxy for dry conversions).
When token IDs are present, text-derived spans are used only with a caller
supplied ``offset_mapping`` or when word count exactly equals response
token count; otherwise masks fail safe to zero rather than landing on the
wrong BPE tokens.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any

__all__ = [
    "convert_with_echo_masks",
    "build_echo_obs_masks",
    "build_action_fork_weights",
    "build_rltl_insight_masks",
    "segments_from_transcript",
    "attach_trace",
    "normalize_fork_weights",
    "ECHO_MAX_TOKENS",
    "TOOL_CALL_WEIGHT",
    "FILLER_WEIGHT",
]

ECHO_MAX_TOKENS = 384
TOOL_CALL_WEIGHT = 1.5
FILLER_WEIGHT = 0.5

_INFORMATIVE = re.compile(
    r"(HTTP/\d|HTTP\s[1-5]\d\d|\"status\"\s*:\s*[1-5]\d\d|\b[1-5]\d\d\s+(?:OK|Bad|Forbidden|Not Found|Error)"
    r"|AddressSanitizer|sanitizer|runtime error|SUMMARY:"
    r"|pytest|FAILED|PASSED|tests? passed|no tests ran"
    r"|error:|warning:|segmentation|OOB|out-of-bounds)",
    re.IGNORECASE,
)
_BUILD_LOG = re.compile(
    r"(^-- |cmake|tar: |Creating archive|^\[\s*\d+%\]\s+(?:Building|Linking|Built target))",
    re.IGNORECASE | re.MULTILINE,
)
_EXPECT_RE = re.compile(r"<expect>.*?</expect>", re.IGNORECASE | re.DOTALL)
_THINK_OPEN = re.compile(r"<think>", re.IGNORECASE)
_THINK_CLOSE = re.compile(r"</think>", re.IGNORECASE)
_DSML_OPEN = "<\uff5cdsml\uff5cinvoke"
_DSML_CLOSE = "</\uff5cdsml\uff5cinvoke>"
_WORD = re.compile(r"\S+")
_SENTENCE_END = re.compile(r"[.!?]+(?=\s|$)")
_FILLER = frozenset(
    {"the", "a", "an", "maybe", "perhaps", "just", "like", "well", "so", "um", "actually"}
)
_OBSERVATION_KINDS = frozenset(
    {"observation", "tool_result", "tool_output", "output", "user", "result"}
)


def _get(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, Mapping):
        return item.get(name, default)
    return getattr(item, name, default)


def _flatten(samples: Any) -> list[Any]:
    if samples is None:
        return []
    out: list[Any] = []
    for item in samples:
        if isinstance(item, (list, tuple)):
            out.extend(_flatten(item))
        else:
            out.append(item)
    return out


def _full_tokens(sample: Any) -> list[int]:
    raw = _get(sample, "tokens", _get(sample, "input_ids", _get(sample, "ids")))
    if raw is not None and not isinstance(raw, (str, bytes)):
        try:
            return [int(t) for t in raw]  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return []
    return []


def _response_length(sample: Any, n_full: int) -> int:
    raw = _get(sample, "response_length", _get(sample, "response_len"))
    if raw is None:
        return n_full
    try:
        length = int(raw)
    except (TypeError, ValueError):
        return n_full
    return max(0, min(n_full, length)) if n_full else max(0, length)


def _response_text(sample: Any) -> str:
    for name in ("response", "text", "content"):
        value = _get(sample, name)
        if isinstance(value, str) and value:
            return value
    metadata = _get(sample, "metadata")
    if isinstance(metadata, Mapping):
        for name in ("response", "text"):
            value = metadata.get(name)
            if isinstance(value, str) and value:
                return value
    return ""


def _response_view(sample: Any) -> tuple[list[int], list[str], str, int]:
    """Return ``(response_ids, response_words, response_text, prompt_len)``."""
    full = _full_tokens(sample)
    resp_len = _response_length(sample, len(full))
    prompt_len = max(0, len(full) - resp_len)
    text = _response_text(sample)
    words = text.split() if text else []
    if full:
        return full[len(full) - resp_len:] if resp_len else [], words, text, prompt_len
    if text:
        words = _WORD.findall(text)
        ids = [
            int(hashlib.sha256(w.encode("utf-8")).hexdigest()[:8], 16) % 129280 for w in words
        ]
        return ids, words, text, 0
    segments = _get(sample, "segments")
    ids_from_segments: list[int] = []
    if isinstance(segments, Sequence):
        for seg in segments:
            if isinstance(seg, Mapping) and isinstance(seg.get("tokens"), Sequence):
                ids_from_segments.extend(int(t) for t in seg["tokens"])  # type: ignore[arg-type]
    return ids_from_segments, [], text, 0


def _align_words(words: list[str], n_tokens: int, prompt_len: int) -> list[str]:
    """Slice full-sequence words down to the response window when aligned."""
    if len(words) == n_tokens:
        return list(words)
    if prompt_len and len(words) > n_tokens and len(words) - n_tokens >= 0:
        # Full text with prompt words: response words are the tail only when
        # the word count matches the full token count exactly.
        return list(words[-n_tokens:]) if n_tokens else []
    return list(words)


def _word_spans(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in _WORD.finditer(text)]


def _token_char_spans(
    sample: Any, n_tokens: int, prompt_len: int
) -> list[tuple[int, int]] | None:
    """Per-token char spans from ``offset_mapping`` when the caller supplies
    them (full-sequence or response coordinates), else ``None``."""
    raw = _get(sample, "offset_mapping", _get(sample, "token_offsets"))
    if raw is None:
        metadata = _get(sample, "metadata")
        if isinstance(metadata, Mapping):
            raw = metadata.get("offset_mapping") or metadata.get("token_offsets")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return None
    spans: list[tuple[int, int]] = []
    for entry in raw:
        if not isinstance(entry, Sequence) or isinstance(entry, (str, bytes)) or len(entry) != 2:
            return None
        try:
            spans.append((int(entry[0]), int(entry[1])))
        except (TypeError, ValueError):
            return None
    if prompt_len and len(spans) == n_tokens + prompt_len:
        return spans[prompt_len:]
    if len(spans) == n_tokens:
        return spans
    return None


def _aligned_word_spans(
    sample: Any, word_texts: list[str], text: str, n_tokens: int, prompt_len: int
) -> list[tuple[int, int]] | None:
    """Char spans for text-proxy alignment, only when word count == token
    count (or caller offset mapping exists). Returns ``None`` when text
    cannot be aligned to tokens exactly — masks must fail safe to zero
    rather than land on the wrong BPE tokens."""
    offsets = _token_char_spans(sample, n_tokens, prompt_len)
    if offsets is not None:
        return offsets
    words = _align_words(word_texts, n_tokens, prompt_len)
    if len(words) != n_tokens:
        return None
    spans = _word_spans(text)
    if len(spans) != n_tokens:
        # Sliced-word case (full text): take the trailing spans.
        if len(words) == n_tokens and len(spans) > n_tokens:
            return spans[-n_tokens:]
        return None
    return spans


def _is_full_coord(spans: Sequence[tuple[int, int]], n_tokens: int, prompt_len: int) -> bool:
    """Per-sample coordinate decision: full-sequence iff any end exceeds the
    response length (segments from one producer share one coordinate system)."""
    return bool(prompt_len) and any(end > n_tokens for _s, end in spans)


def _shift_span(
    start: int, end: int, n_tokens: int, prompt_len: int, *, full_coord: bool
) -> tuple[int, int]:
    if full_coord:
        start -= prompt_len
        end -= prompt_len
    start = max(0, start)
    end = min(n_tokens, max(start, end))
    return start, end


_KNOWN_SEGMENT_KINDS = frozenset(
    {
        "system", "expect", "think", "tool_call", "observation", "tool_result",
        "tool_output", "output", "user", "result", "build_log", "insight", "assistant",
    }
)


def _event_kind(event: Mapping[str, Any]) -> str:
    explicit = str(event.get("kind") or event.get("type") or "").lower()
    if explicit in _KNOWN_SEGMENT_KINDS:
        return explicit
    text = str(event.get("text") or event.get("content") or "")
    lowered = text.lower()
    if "<expect>" in lowered:
        return "expect"
    if _DSML_OPEN in lowered:
        return "tool_call"
    if "<think>" in lowered:
        return "think"
    role = str(event.get("role") or "").lower()
    if role == "system":
        return "system"
    if role in ("tool", "observation", "user"):
        return "observation" if role != "user" else "user"
    if role == "assistant":
        return "assistant"
    return explicit or role or "observation"


def segments_from_transcript(transcript: Any) -> list[dict[str, Any]]:
    """Build token segments from a rollout transcript (producer for live data).

    Each event is a mapping with ``text``/``content`` and optional
    ``token_start``/``token_end`` (or ``start``/``end``) offsets, ``role``/
    ``kind``, ``turn`` and per-token ``entropies``. Events without offsets
    fall back to cumulative whitespace-word counts (proxy alignment only;
    live callers should supply tokenizer offsets).
    """
    if not isinstance(transcript, Sequence) or isinstance(transcript, (str, bytes)):
        return []
    segments: list[dict[str, Any]] = []
    cursor = 0
    for position, event in enumerate(transcript):
        if not isinstance(event, Mapping):
            continue
        text = str(event.get("text") or event.get("content") or "")
        try:
            start = int(event.get("token_start", event.get("start", cursor)))
            end = int(event.get("token_end", event.get("end", start + len(text.split()))))
        except (TypeError, ValueError):
            start, end = cursor, cursor + len(text.split())
        if end < start:
            end = start
        cursor = end
        segments.append(
            {
                "start": start,
                "end": end,
                "kind": _event_kind(event),
                "text": text,
                "turn": event.get("turn", position),
            }
        )
    return segments


def _transcript_of(sample: Any) -> Any:
    for name in ("transcript", "events", "trace"):
        value = _get(sample, name)
        if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            return value
    metadata = _get(sample, "metadata")
    if isinstance(metadata, Mapping):
        for name in ("transcript", "events"):
            value = metadata.get(name)
            if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
                return value
    return None


def _transcript_entropies(sample: Any) -> list[float] | None:
    transcript = _transcript_of(sample)
    if not transcript:
        return None
    out: list[float] = []
    for event in transcript:
        if not isinstance(event, Mapping):
            return None
        values = event.get("entropies") or event.get("entropy")
        if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
            return None
        try:
            out.extend(float(v) for v in values)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
    return out or None


def _transcript_insight(sample: Any) -> str | None:
    transcript = _transcript_of(sample)
    if not transcript:
        return None
    for event in reversed(list(transcript)):
        if isinstance(event, Mapping) and _event_kind(event) == "insight":
            text = str(event.get("text") or event.get("content") or "")
            if text:
                return text
    return None


def attach_trace(sample: Any, transcript: Any) -> Any:
    """Attach derived segments/entropies/insight to a sample in place.

    Existing explicit fields win: segments/entropies/insight already on the
    sample are never overwritten. Returns the sample for chaining.
    """
    segments = segments_from_transcript(transcript)
    entropies = _transcript_entropies({"transcript": transcript})
    insight = _transcript_insight({"transcript": transcript})
    updates: dict[str, Any] = {}
    if segments:
        updates["segments"] = segments
    if entropies:
        updates["entropies"] = entropies
    if insight:
        updates["rltl_insight"] = insight
    if isinstance(sample, dict):
        for key, value in updates.items():
            sample.setdefault(key, value)
    else:
        for key, value in updates.items():
            try:
                if getattr(sample, key, None) is None:
                    setattr(sample, key, value)
            except Exception:
                pass
    return sample


def _segment_spans(sample: Any, n_tokens: int, prompt_len: int) -> list[dict[str, Any]]:
    segments = _get(sample, "segments")
    if segments is None:
        derived = segments_from_transcript(_transcript_of(sample))
        segments = derived or None
    if not isinstance(segments, Sequence) or isinstance(segments, (str, bytes)):
        return []
    raw: list[tuple[int, int, Mapping[str, Any]]] = []
    for seg in segments:
        if not isinstance(seg, Mapping):
            continue
        try:
            start = int(seg.get("start", 0))
            end = int(seg.get("end", n_tokens))
        except (TypeError, ValueError):
            continue
        raw.append((start, end, seg))
    full_coord = _is_full_coord([(s, e) for s, e, _ in raw], n_tokens, prompt_len)
    out: list[dict[str, Any]] = []
    for start0, end0, seg in raw:
        start, end = _shift_span(start0, end0, n_tokens, prompt_len, full_coord=full_coord)
        out.append(
            {
                "start": start,
                "end": end,
                "kind": str(seg.get("kind") or seg.get("type") or "").lower(),
                "text": str(seg.get("text") or ""),
                "turn": seg.get("turn"),
            }
        )
    return out


def _is_informative(text: str) -> bool:
    return bool(text) and bool(_INFORMATIVE.search(text))


def _is_build_log(kind: str, text: str) -> bool:
    if kind in ("build_log", "build", "compile_log"):
        return True
    return bool(_BUILD_LOG.search(text))


def _echo_masks_segmented(sample: Any, n_tokens: int, prompt_len: int) -> list[int] | None:
    segments = _segment_spans(sample, n_tokens, prompt_len)
    if not segments:
        return None
    masks = [0] * n_tokens
    for index, seg in enumerate(segments):
        kind = seg["kind"]
        length = seg["end"] - seg["start"]
        if length <= 0 or length > ECHO_MAX_TOKENS:
            continue
        if kind == "system" and (seg["turn"] in (0, "0") or index == 0):
            continue
        if kind not in _OBSERVATION_KINDS:
            continue
        if _is_build_log(kind, seg["text"]):
            continue
        prev = segments[index - 1] if index else None
        prev_is_expect = prev is not None and (
            prev["kind"] == "expect" or "<expect>" in prev["text"].lower()
        )
        if not prev_is_expect:
            continue
        if not _is_informative(seg["text"]):
            continue
        for pos in range(seg["start"], seg["end"]):
            masks[pos] = 1
    return masks


def _echo_masks_from_text(
    sample: Any, n_tokens: int, word_texts: list[str], text: str, prompt_len: int
) -> list[int]:
    masks = [0] * n_tokens
    spans = _get(sample, "echo_spans")
    if isinstance(spans, Sequence) and spans and not text:
        pairs = [
            (int(s[0]), int(s[1]))
            for s in spans
            if isinstance(s, Sequence) and len(s) == 2
        ]
        full_coord = _is_full_coord(pairs, n_tokens, prompt_len)
        for start0, end0 in pairs:
            start, end = _shift_span(start0, end0, n_tokens, prompt_len, full_coord=full_coord)
            if 0 <= start < end <= n_tokens and end - start <= ECHO_MAX_TOKENS:
                for pos in range(start, end):
                    masks[pos] = 1
        return masks
    if not text or not word_texts:
        return masks
    char_spans = _aligned_word_spans(sample, word_texts, text, n_tokens, prompt_len)
    if char_spans is None:
        return masks
    word_count = n_tokens
    for match in _EXPECT_RE.finditer(text):
        obs_start = match.end()
        stops = [
            pos
            for pat in (_THINK_OPEN, _EXPECT_RE)
            for pos in [m.start() for m in pat.finditer(text, obs_start)]
        ]
        dsml = text.lower().find(_DSML_OPEN, obs_start)
        if dsml >= obs_start:
            stops.append(dsml)
        obs_end = min(stops) if stops else len(text)
        obs_text = text[obs_start:obs_end]
        if _is_build_log("", obs_text) or not _is_informative(obs_text):
            continue
        indices = [
            i
            for i in range(word_count)
            if char_spans[i][0] >= obs_start and char_spans[i][1] <= obs_end
        ]
        if not indices or len(indices) > ECHO_MAX_TOKENS:
            continue
        for i in indices:
            masks[i] = 1
    return masks


def build_echo_obs_masks(sample: Any) -> list[int]:
    """ECHO observation mask for one sample, response-aligned."""
    ids, words, text, prompt_len = _response_view(sample)
    segmented = _echo_masks_segmented(sample, len(ids), prompt_len)
    if segmented is not None:
        return segmented
    return _echo_masks_from_text(sample, len(ids), words, text, prompt_len)


def _think_token_indices(
    sample: Any, n_tokens: int, word_texts: list[str], text: str, prompt_len: int
) -> set[int]:
    indices: set[int] = set()
    for seg in _segment_spans(sample, n_tokens, prompt_len):
        if seg["kind"] == "think":
            indices.update(range(seg["start"], seg["end"]))
    if indices or not text:
        return indices
    char_spans = _aligned_word_spans(sample, word_texts, text, n_tokens, prompt_len)
    if char_spans is None:
        return indices
    word_count = n_tokens
    for match in _THINK_OPEN.finditer(text):
        close = _THINK_CLOSE.search(text, match.end())
        end_char = close.start() if close else len(text)
        for i in range(word_count):
            if char_spans[i][0] >= match.end() and char_spans[i][1] <= end_char:
                indices.add(i)
    return indices


def _tool_call_indices(
    sample: Any, n_tokens: int, word_texts: list[str], text: str, prompt_len: int
) -> set[int]:
    indices: set[int] = set()
    for seg in _segment_spans(sample, n_tokens, prompt_len):
        if seg["kind"] in ("tool_call", "toolcall", "invoke"):
            indices.update(range(seg["start"], seg["end"]))
    explicit = _get(sample, "tool_call_spans")
    if isinstance(explicit, Sequence):
        pairs = [
            (int(s[0]), int(s[1]))
            for s in explicit
            if isinstance(s, Sequence) and len(s) == 2
        ]
        full_coord = _is_full_coord(pairs, n_tokens, prompt_len)
        for start0, end0 in pairs:
            start, end = _shift_span(start0, end0, n_tokens, prompt_len, full_coord=full_coord)
            indices.update(range(start, end))
    if indices or not text:
        return indices
    lowered = text.lower()
    char_spans = _aligned_word_spans(sample, word_texts, text, n_tokens, prompt_len)
    if char_spans is None:
        return indices
    word_count = n_tokens
    search_from = 0
    while True:
        start = lowered.find(_DSML_OPEN, search_from)
        if start < 0:
            break
        close = lowered.find(_DSML_CLOSE, start)
        end_char = close + len(_DSML_CLOSE) if close >= 0 else len(text)
        for i in range(word_count):
            if char_spans[i][0] >= start and char_spans[i][1] <= end_char:
                indices.add(i)
        search_from = end_char
    return indices


def normalize_fork_weights(weights: Sequence[float]) -> list[float]:
    """Normalize per sequence to mean exactly ``1.0`` (empty stays empty)."""
    values = [float(w) for w in weights]
    if not values:
        return []
    mean = sum(values) / len(values)
    if not math.isfinite(mean) or mean <= 0:
        return [1.0] * len(values)
    return [w / mean for w in values]


def build_action_fork_weights(sample: Any) -> list[float]:
    """Action-fork weights for one sample, mean-normalized to ``1.0``."""
    ids, words, text, prompt_len = _response_view(sample)
    n_tokens = len(ids)
    if n_tokens == 0:
        return []
    weights = [1.0] * n_tokens
    for idx in _tool_call_indices(sample, n_tokens, words, text, prompt_len):
        weights[idx] = TOOL_CALL_WEIGHT
    think = _think_token_indices(sample, n_tokens, words, text, prompt_len)
    entropies_raw = _get(sample, "entropies", _get(sample, "entropy"))
    if entropies_raw is None:
        entropies_raw = _transcript_entropies(sample)
    entropies: list[float] | None = None
    if isinstance(entropies_raw, Sequence) and not isinstance(entropies_raw, (str, bytes)):
        try:
            candidate = [float(v) for v in entropies_raw]  # type: ignore[arg-type]
        except (TypeError, ValueError):
            candidate = []
        if len(candidate) == n_tokens:
            entropies = candidate
        elif prompt_len and len(candidate) == n_tokens + prompt_len:
            entropies = candidate[prompt_len:]
    if think and entropies is not None:
        think_sorted = sorted(entropies[i] for i in think)
        rank = max(0, math.ceil(0.8 * len(think_sorted)) - 1)
        threshold = think_sorted[rank]
        for idx in think:
            weights[idx] = TOOL_CALL_WEIGHT if entropies[idx] >= threshold else FILLER_WEIGHT
    elif think:
        aligned = _align_words(words, n_tokens, prompt_len)
        for idx in think:
            word = aligned[idx].strip("<>/\"' ").lower() if idx < len(aligned) else ""
            if word in _FILLER:
                weights[idx] = FILLER_WEIGHT
    return normalize_fork_weights(weights)


def _insight_meta(sample: Any, *names: str) -> Any:
    value = None
    for name in names:
        value = _get(sample, name)
        if value is not None:
            return value
    metadata = _get(sample, "metadata")
    if isinstance(metadata, Mapping):
        for name in names:
            if metadata.get(name) is not None:
                return metadata[name]
    return value


def build_rltl_insight_masks(sample: Any) -> list[int]:
    """RLTL;DR insight mask; only unlocked ``0/8`` tasks with an insight."""
    ids, words, text, prompt_len = _response_view(sample)
    n_tokens = len(ids)
    masks = [0] * n_tokens
    if n_tokens == 0:
        return masks
    passes = _insight_meta(sample, "passes", "group_passes", "group_pass_count")
    attempts = _insight_meta(sample, "attempts", "n_rollouts", "group_size")
    if passes is None or int(passes) != 0:
        return masks
    if attempts is None or int(attempts) != 8:
        return masks
    for seg in _segment_spans(sample, n_tokens, prompt_len):
        if seg["kind"] == "insight":
            for pos in range(seg["start"], seg["end"]):
                masks[pos] = 1
            return masks
    span = _get(sample, "insight_span", _get(sample, "rltl_insight_span"))
    if isinstance(span, Sequence) and not isinstance(span, (str, bytes)) and len(span) == 2:
        # Explicit spans are token coordinates (full or response; decided
        # per sample by _is_full_coord).
        full_coord = _is_full_coord([(int(span[0]), int(span[1]))], n_tokens, prompt_len)
        start, end = _shift_span(
            int(span[0]), int(span[1]), n_tokens, prompt_len, full_coord=full_coord
        )
        for pos in range(start, end):
            masks[pos] = 1
        return masks
    insight = _insight_meta(sample, "rltl_insight", "insight")
    if not (isinstance(insight, str) and insight):
        insight = _transcript_insight(sample)
    if not (isinstance(insight, str) and text):
        return masks
    pos = text.find(insight)
    if pos < 0:
        return masks
    sentences = list(_SENTENCE_END.finditer(insight))
    if len(sentences) > 2:
        start, end = pos, pos + sentences[1].end()
    else:
        start, end = pos, pos + len(insight)
    char_spans = _aligned_word_spans(sample, words, text, n_tokens, prompt_len)
    if char_spans is None:
        return masks
    for i in range(n_tokens):
        if char_spans[i][0] >= start and char_spans[i][1] <= end:
            masks[i] = 1
    return masks


def _raw_reward(sample: Any) -> float:
    for value in (
        _get(sample, "reward"),
        _insight_meta(sample, "raw_reward", "reward"),
    ):
        if value is not None:
            try:
                return float(value)
            except (TypeError, ValueError):
                pass
    return 0.0


def _post_processed_rewards(samples: list[Any]) -> list[float]:
    """Rewards through the contract post-process when R_term data exists.

    A custom converter replaces Miles' whole conversion (including its
    reward post-process), so apply ``trainer.rewards`` here when every
    sample carries a terminal tier; otherwise fall back to raw rewards.
    """
    records: list[dict[str, Any]] = []
    for idx, sample in enumerate(samples):
        metadata = _get(sample, "metadata")
        meta: Mapping[str, Any] = metadata if isinstance(metadata, Mapping) else {}
        record: dict[str, Any] = dict(meta)
        for name in ("R_term", "outcome", "y_gt", "p", "turns", "s_T"):
            value = _get(sample, name, meta.get(name))
            if value is not None:
                record[name] = value
        record.setdefault("group_index", str(_get(sample, "group_index", idx)))
        record.setdefault("rollout_id", str(_get(sample, "rollout_id", idx)))
        if "R_term" not in record and "outcome" not in record:
            return [_raw_reward(s) for s in samples]
        records.append(record)
    try:
        from trainer.rewards import pprs_brier_post_process
    except Exception:
        return [_raw_reward(s) for s in samples]
    try:
        _raw, advantages = pprs_brier_post_process([], samples=records)
        return [float(a) for a in advantages]
    except (TypeError, ValueError):
        return [_raw_reward(s) for s in samples]


def convert_with_echo_masks(args: Any = None, samples: Any = None) -> dict[str, Any]:
    """Miles ``--custom-convert-samples-to-train-data-path`` hook.

    Returns the Miles train-data dict plus ``echo_obs_masks``,
    ``action_fork_weights``, ``rltl_insight_masks`` and
    ``modified_response_masks`` (all response-aligned). Aliases
    ``input_ids``/``loss_mask`` are included for direct callers.
    """
    records = _flatten(samples if samples is not None else args)
    tokens: list[list[int]] = []
    response_lengths: list[int] = []
    loss_masks: list[list[int]] = []
    modified_masks: list[list[int]] = []
    echo_masks: list[list[int]] = []
    fork_weights: list[list[float]] = []
    insight_masks: list[list[int]] = []
    truncated: list[int] = []
    sample_indices: list[Any] = []
    rollout_ids: list[Any] = []
    rollout_log_probs: list[Any] = []
    metadata_list: list[Any] = []
    have_rollout_logprobs = False
    for idx, sample in enumerate(records):
        full = _full_tokens(sample)
        resp_len = _response_length(sample, len(full))
        tokens.append(full)
        response_lengths.append(resp_len)
        raw_mask = _get(sample, "loss_mask", _get(sample, "response_mask", _get(sample, "loss_masks")))
        if isinstance(raw_mask, Sequence) and not isinstance(raw_mask, (str, bytes)):
            mask = [1 if int(v) else 0 for v in raw_mask]  # type: ignore[arg-type]
            if len(mask) == len(full) and resp_len < len(full):
                mask = mask[-resp_len:] if resp_len else []
            mask = (mask + [0] * resp_len)[:resp_len]
        else:
            mask = [1] * resp_len
        if bool(_get(sample, "remove_sample", False)):
            mask = [0] * resp_len
        loss_masks.append(mask)
        raw_mod = _get(
            sample, "modified_response_masks", _get(sample, "modified_response_mask")
        )
        if isinstance(raw_mod, Sequence) and not isinstance(raw_mod, (str, bytes)):
            mod = [1 if int(v) else 0 for v in raw_mod]  # type: ignore[arg-type]
            if len(mod) == len(full) and resp_len < len(full):
                mod = mod[-resp_len:] if resp_len else []
            modified_masks.append((mod + [0] * resp_len)[:resp_len])
        else:
            modified_masks.append(list(mask))
        echo_masks.append(build_echo_obs_masks(sample))
        fork_weights.append(build_action_fork_weights(sample))
        insight_masks.append(build_rltl_insight_masks(sample))
        status = str(_get(sample, "status", "")).lower()
        truncated.append(1 if "truncat" in status else 0)
        sample_indices.append(_get(sample, "index", idx))
        rollout_ids.append(_get(sample, "rollout_id", _get(sample, "index", idx)))
        logprobs = _get(sample, "rollout_log_probs", _get(sample, "log_probs"))
        if logprobs is not None:
            have_rollout_logprobs = True
        rollout_log_probs.append(logprobs)
        metadata_list.append(_get(sample, "metadata", {}))
    rewards = _post_processed_rewards(records)
    raw_rewards = [_raw_reward(s) for s in records]
    out: dict[str, Any] = {
        "tokens": tokens,
        "response_lengths": response_lengths,
        "rewards": rewards,
        "raw_reward": raw_rewards,
        "truncated": truncated,
        "sample_indices": sample_indices,
        "loss_masks": loss_masks,
        "rollout_ids": rollout_ids,
        "modified_response_masks": modified_masks,
        "echo_obs_masks": echo_masks,
        "action_fork_weights": fork_weights,
        "rltl_insight_masks": insight_masks,
        "input_ids": tokens,
        "loss_mask": loss_masks,
    }
    if have_rollout_logprobs:
        out["rollout_log_probs"] = rollout_log_probs
    if any(isinstance(m, Mapping) and m for m in metadata_list):
        out["metadata"] = metadata_list
    return out
