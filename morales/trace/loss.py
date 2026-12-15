"""UP-GRPO custom loss with ECHO and RLTL;DR auxiliary terms (Miles hook).

``up_echo_loss(args, batch, logits, sum_of_sample_mean)`` is the Miles
``--loss-type custom_loss --custom-loss-function-path`` hook (canonical
module ``morales.trace.loss``; ``rl.loss`` remains as a back-compat shim).

Policy term (UP-GRPO)
    ``advantages > 0``: unclipped stop-gradient self-anchored breakthrough
    term ``-(logp - logp.detach()) * adv`` — forward value zero, gradient the
    full policy gradient, never clipped away.
    ``advantages <= 0``: standard clipped surrogate with ``eps = 0.2``.
    Tokens are weighted by ``action_fork_weights`` and excluded when
    ``modified_response_masks`` (MIS) marks them out or when an importance
    weight is at/below the ``rs_veto`` threshold (default ``1e-4``).

Auxiliary terms (zero extra forward passes, same logits)
    ``+ 0.04 * CE(logits, tokens, mask=echo_obs_masks)`` (ECHO world model)
    ``+ 0.05 * CE(logits, tokens, mask=rltl_insight_masks)`` (RLTL;DR)

Batch/logits alignment: ``logits[s][t]`` is the distribution predicting
``tokens[s][t]`` (Miles hands the loss response-aligned tokens). When torch
is installed and ``logits`` is a tensor, the returned loss is a
``torch.Tensor`` with gradients; otherwise (CPU-only scaffolds) the same
math runs on nested lists and the loss is a float. ``echo_loss`` (the
weighted ECHO term) is always present in the metrics dict.
"""

from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

try:  # Miles runtime has torch; the public CPU scaffold does not require it.
    import torch  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - environment dependent
    torch = None  # type: ignore[assignment]

__all__ = [
    "up_echo_loss",
    "masked_cross_entropy",
    "token_policy_term",
    "ECHO_COEF",
    "RLTL_COEF",
    "CLIP_EPS",
    "RS_VETO",
]

ECHO_COEF = 0.04
RLTL_COEF = 0.05
CLIP_EPS = 0.2
RS_VETO = 1e-4


def _get(item: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if isinstance(item, Mapping):
            if name in item and item[name] is not None:
                return item[name]
        else:
            value = getattr(item, name, None)
            if value is not None:
                return value
    return default


def _arg(args: Any, *names: str, default: Any) -> Any:
    value = _get(args, *names, default=None) if args is not None else None
    return default if value is None else value


def _as_list(value: Any) -> list[Any] | None:
    """List form of a sequence/tensor/array column, else ``None``.

    Torch tensors and numpy arrays are not ``collections.abc.Sequence``;
    their ``tolist()`` is the reliable conversion (Miles prepared batches
    are tensorized).
    """
    if value is None or isinstance(value, (str, bytes, Mapping)):
        return None
    if _is_tensor(value):
        return value.detach().cpu().tolist()  # type: ignore[union-attr]
    if hasattr(value, "tolist") and not isinstance(value, (list, tuple)):
        try:
            converted = value.tolist()
        except Exception:
            return None
        return list(converted) if isinstance(converted, list) else [converted]
    if isinstance(value, Sequence):
        return list(value)
    return None


def _float_list(value: Any, length: int, default: float) -> list[float]:
    seq = _as_list(value)
    if seq is not None:
        try:
            out = [float(v) for v in seq]
        except (TypeError, ValueError):
            return [default] * length
        return (out + [default] * length)[:length]
    return [default] * length


def _int_mask(value: Any, length: int, default: int = 1) -> list[int]:
    return [1 if v else 0 for v in _float_list(value, length, float(default))]


def _logsumexp(row: Sequence[float]) -> float:
    peak = max(row)
    return peak + math.log(sum(math.exp(v - peak) for v in row))


def masked_cross_entropy(
    logits: Sequence[Sequence[Sequence[float]]],
    tokens: Sequence[Sequence[int]],
    mask: Sequence[Sequence[int]] | None = None,
) -> float:
    """Mean masked token CE over nested list logits (pure-python path)."""
    total = 0.0
    count = 0
    for s, sample_logits in enumerate(logits):
        row_tokens = tokens[s] if s < len(tokens) else []
        row_mask = mask[s] if mask is not None and s < len(mask) else None
        for t, row in enumerate(sample_logits):
            if row_mask is not None and t < len(row_mask) and not row_mask[t]:
                continue
            if t >= len(row_tokens) or not row:
                continue
            token = int(row_tokens[t])
            if not 0 <= token < len(row):
                continue
            total += _logsumexp(row) - float(row[token])
            count += 1
    return total / count if count else 0.0


def token_policy_term(
    logp: float,
    old_logp: float,
    advantage: float,
    *,
    eps_clip: float = CLIP_EPS,
) -> float:
    """Per-token UP-GRPO surrogate value.

    Positive advantages use the stop-gradient self-anchored term
    ``-(logp - logp.detach()) * adv``: forward value ``0.0`` on both paths
    (the pure path has no gradient to carry the breakthrough update; the
    torch path differentiates it to the full REINFORCE gradient).
    Negative advantages use the clipped surrogate.
    """
    if advantage > 0:
        return 0.0
    ratio = math.exp(max(-50.0, min(50.0, logp - old_logp)))
    clipped = min(max(ratio, 1.0 - eps_clip), 1.0 + eps_clip)
    return -min(ratio * advantage, clipped * advantage)


def _coerce_samples(batch: Any) -> list[dict[str, Any]]:
    """Normalize a Miles batch (mapping of lists or sample records)."""
    if isinstance(batch, Mapping):
        return _samples_from_mapping(batch)
    if isinstance(batch, Sequence) and not isinstance(batch, (str, bytes)):
        samples = []
        for item in batch:
            tokens = _get(item, "response_tokens", "unconcat_tokens", "tokens", "input_ids", default=[]) or []
            tokens = list(_as_list(tokens) or [])
            total_len = len(tokens)
            resp_len_raw = _get(item, "response_length", "response_len")
            if resp_len_raw is not None:
                try:
                    resp_len = int(resp_len_raw)
                except (TypeError, ValueError):
                    resp_len = len(tokens)
                if 0 < resp_len < len(tokens):
                    tokens = tokens[-resp_len:]
            adv_value = _get(item, "advantage", "advantages", default=0.0)
            adv_seq = _as_list(adv_value)
            if adv_seq is not None:
                adv_scalar, adv_list = None, [float(v) for v in adv_seq]
            else:
                adv_scalar, adv_list = float(adv_value or 0.0), None
            samples.append(
                {
                    "tokens": tokens,
                    "advantage": adv_scalar,
                    "advantages": adv_list,
                    "total_length": total_len,
                    "prompt_length": max(0, total_len - len(tokens)),
                    "old_log_probs": _get(item, "old_log_probs", "log_probs"),
                    "loss_mask": _get(item, "loss_mask", "loss_masks", "response_mask"),
                    "modified_response_masks": _get(item, "modified_response_masks"),
                    "action_fork_weights": _get(item, "action_fork_weights"),
                    "echo_obs_masks": _get(item, "echo_obs_masks"),
                    "rltl_insight_masks": _get(item, "rltl_insight_masks"),
                    "rs_weights": _get(item, "rs_weights", "importance_weights"),
                }
            )
        return samples
    return []


def _batch_column(batch: Mapping[str, Any], names: Sequence[str], index: int) -> Any:
    for name in names:
        value = batch.get(name)
        seq = _as_list(value)
        if seq is None:
            continue
        if index < len(seq):
            entry = seq[index]
            if _as_list(entry) is not None:
                return entry
            # flat per-token column for a single sample
            return seq if index == 0 else None
    return None


def _samples_from_mapping(batch: Mapping[str, Any]) -> list[dict[str, Any]]:
    input_ids = (
        _get(batch, "response_tokens", "unconcat_tokens", "input_ids", "tokens", default=[]) or []
    )
    resp_lengths = _as_list(_get(batch, "response_lengths", default=[])) or []
    total_lengths = _as_list(_get(batch, "total_lengths", default=[])) or []
    input_list = _as_list(input_ids) or []
    samples: list[dict[str, Any]] = []
    for s in range(len(input_list)):
        full_tokens = list(input_list[s])
        resp_len = None
        if s < len(resp_lengths):
            try:
                resp_len = int(resp_lengths[s])
            except (TypeError, ValueError):
                resp_len = None
        total_len = len(full_tokens)
        if s < len(total_lengths):
            try:
                total_len = int(total_lengths[s])
            except (TypeError, ValueError):
                total_len = len(full_tokens)
        tokens = (
            full_tokens[-resp_len:]
            if resp_len is not None and 0 < resp_len < len(full_tokens)
            else full_tokens
        )
        adv_list_raw = _as_list(_get(batch, "advantages", "advantage", default=[]))
        advantage: float | None = 0.0
        advantages: list[float] | None = None
        if adv_list_raw is not None and s < len(adv_list_raw):
            entry = adv_list_raw[s]
            entry_list = _as_list(entry)
            if entry_list is not None:
                advantages = [float(v) for v in entry_list]
                advantage = None
            else:
                advantage = float(entry)
        samples.append(
            {
                "tokens": tokens,
                "advantage": advantage,
                "advantages": advantages,
                "total_length": total_len,
                "prompt_length": max(0, total_len - len(tokens)),
                "old_log_probs": _batch_column(batch, ("old_log_probs", "log_probs"), s),
                "loss_mask": _batch_column(
                    batch, ("loss_mask", "loss_masks", "response_mask"), s
                ),
                "modified_response_masks": _batch_column(
                    batch, ("modified_response_masks", "modified_response_mask"), s
                ),
                "action_fork_weights": _batch_column(batch, ("action_fork_weights",), s),
                "echo_obs_masks": _batch_column(batch, ("echo_obs_masks",), s),
                "rltl_insight_masks": _batch_column(batch, ("rltl_insight_masks",), s),
                "rs_weights": _batch_column(batch, ("rs_weights", "importance_weights"), s),
            }
        )
    return samples


def _is_tensor(value: Any) -> bool:
    return torch is not None and isinstance(value, torch.Tensor)


def _aligned_values(
    value: Any, resp_len: int, offset: int, default: float
) -> list[float]:
    """Response-aligned values from a response- or full-length column."""
    seq = _as_list(value)
    if seq is None:
        return [default] * resp_len
    try:
        out = [float(v) for v in seq]
    except (TypeError, ValueError):
        return [default] * resp_len
    if offset and len(out) == resp_len + offset:
        out = out[offset:]
    return (out + [default] * resp_len)[:resp_len]


def _prompt_offset(sample: Mapping[str, Any], rows_len: int, resp_len: int) -> int:
    prompt_len = int(sample.get("prompt_length") or 0)
    if prompt_len > 0 and rows_len == resp_len + prompt_len:
        return prompt_len
    return 0


def _pure_loss(
    samples: list[dict[str, Any]],
    logits: Any,
    *,
    eps_clip: float,
    echo_coef: float,
    rltl_coef: float,
    rs_veto: float,
    sample_mean: bool,
) -> tuple[float, dict[str, float]]:
    rows: list[list[list[float]]] = []
    for s, _sample in enumerate(samples):
        sample_rows = logits[s] if s < len(logits) else []
        rows.append([[float(v) for v in row] for row in sample_rows])
    per_sample: list[list[float]] = []
    echo_total = 0.0
    echo_count = 0
    rltl_total = 0.0
    rltl_count = 0
    pg_tokens = 0
    for s, sample in enumerate(samples):
        tokens = [int(t) for t in sample["tokens"]]
        offset = _prompt_offset(sample, len(rows[s]), len(tokens))
        srows = rows[s][offset:] if offset else rows[s]
        n = len(srows)
        loss_mask = [1 if v else 0 for v in _aligned_values(sample.get("loss_mask"), n, offset, 1.0)]
        modified = [
            1 if v else 0
            for v in _aligned_values(sample.get("modified_response_masks"), n, offset, 1.0)
        ]
        # MIS: an explicit modified mask vetoes its zero tokens; a missing
        # mask means unmodified (all kept).
        if sample.get("modified_response_masks") is None:
            modified = [1] * n
        fork = _aligned_values(sample.get("action_fork_weights"), n, offset, 1.0)
        old = sample.get("old_log_probs")
        old_values = _aligned_values(old, n, offset, 0.0) if old is not None else None
        veto = _aligned_values(sample.get("rs_weights"), n, offset, 1.0)
        echo_mask = [
            1 if v else 0
            for v in _aligned_values(sample.get("echo_obs_masks"), n, offset, 0.0)
        ]
        rltl_mask = [
            1 if v else 0
            for v in _aligned_values(sample.get("rltl_insight_masks"), n, offset, 0.0)
        ]
        terms: list[float] = []
        for t in range(n):
            if t >= len(tokens) or not srows[t]:
                continue
            token = tokens[t]
            if not 0 <= token < len(srows[t]):
                continue
            logp = float(srows[t][token]) - _logsumexp(srows[t])
            old_logp = old_values[t] if old_values is not None else logp
            ce = -logp
            if echo_mask[t]:
                echo_total += ce
                echo_count += 1
            if rltl_mask[t]:
                rltl_total += ce
                rltl_count += 1
            if not loss_mask[t] or not modified[t] or veto[t] <= rs_veto:
                continue
            adv_list = sample.get("advantages")
            adv_t = float(adv_list[t]) if adv_list else float(sample.get("advantage") or 0.0)
            terms.append(
                fork[t] * token_policy_term(logp, old_logp, adv_t, eps_clip=eps_clip)
            )
            pg_tokens += 1
        per_sample.append(terms)
    if sample_mean:
        means = [sum(t) / len(t) for t in per_sample if t]
        pg_loss = sum(means) / len(means) if means else 0.0
    else:
        flat = [v for terms in per_sample for v in terms]
        pg_loss = sum(flat) / len(flat) if flat else 0.0
    echo_ce = echo_total / echo_count if echo_count else 0.0
    rltl_ce = rltl_total / rltl_count if rltl_count else 0.0
    echo_loss = echo_coef * echo_ce
    rltl_loss = rltl_coef * rltl_ce
    metrics = {
        "pg_loss": float(pg_loss),
        "echo_loss": float(echo_loss),
        "echo_ce": float(echo_ce),
        "rltl_loss": float(rltl_loss),
        "rltl_ce": float(rltl_ce),
        "total_loss": float(pg_loss + echo_loss + rltl_loss),
        "echo_tokens": float(echo_count),
        "rltl_tokens": float(rltl_count),
        "pg_tokens": float(pg_tokens),
    }
    return metrics["total_loss"], metrics


def _torch_loss(
    samples: list[dict[str, Any]],
    logits: Any,
    *,
    eps_clip: float,
    echo_coef: float,
    rltl_coef: float,
    rs_veto: float,
    sample_mean: bool,
) -> tuple[Any, dict[str, float]]:
    sample_means: list[Any] = []
    weighted_sums: list[Any] = []
    total_kept = 0.0
    echo_sum_t = None
    rltl_sum_t = None
    pg_tokens = 0
    echo_count = 0
    rltl_count = 0
    for s, sample in enumerate(samples):
        rows = logits[s]
        resp_tokens = [int(t) for t in sample["tokens"]]
        offset = _prompt_offset(sample, int(rows.shape[0]), len(resp_tokens))
        if offset:
            rows = rows[offset:]
        n = int(rows.shape[0])
        m = min(n, len(resp_tokens))
        if m < n:
            rows = rows[:m]
            n = m
        tokens = torch.tensor(resp_tokens[:n], dtype=torch.long)
        logp_all = torch.log_softmax(rows.float(), dim=-1)
        logp = logp_all.gather(1, tokens.unsqueeze(1)).squeeze(1)
        loss_mask = torch.tensor(
            [1 if v else 0 for v in _aligned_values(sample.get("loss_mask"), n, offset, 1.0)],
            dtype=torch.float32,
        )
        modified_raw = sample.get("modified_response_masks")
        modified = (
            torch.tensor(
                [1 if v else 0 for v in _aligned_values(modified_raw, n, offset, 1.0)],
                dtype=torch.float32,
            )
            if modified_raw is not None
            else torch.ones(n)
        )
        fork = torch.tensor(
            _aligned_values(sample.get("action_fork_weights"), n, offset, 1.0),
            dtype=torch.float32,
        )
        veto = torch.tensor(
            _aligned_values(sample.get("rs_weights"), n, offset, 1.0), dtype=torch.float32
        )
        keep = (loss_mask * modified * (veto > rs_veto).float()).detach()
        old_raw = sample.get("old_log_probs")
        if old_raw is not None:
            old_logp = torch.tensor(
                _aligned_values(old_raw, n, offset, 0.0), dtype=torch.float32
            )
        else:
            old_logp = logp.detach()
        adv_list = sample.get("advantages")
        if adv_list:
            advantage_t = torch.tensor(
                _aligned_values(adv_list, n, offset, 0.0), dtype=torch.float32
            )
        else:
            advantage_t = torch.full(
                (n,), float(sample.get("advantage") or 0.0), dtype=torch.float32
            )
        positive = advantage_t > 0
        # Unclipped breakthrough: d/dlogp of -(logp - logp.detach()) is 1,
        # the REINFORCE/AW-SFT gradient (UP-GRPO positive branch).
        up_term = -advantage_t * (logp - logp.detach())
        ratio = torch.exp(torch.clamp(logp - old_logp, -50.0, 50.0))
        clipped = torch.clamp(ratio, 1.0 - eps_clip, 1.0 + eps_clip)
        clipped_term = -torch.minimum(ratio * advantage_t, clipped * advantage_t)
        terms = torch.where(positive, up_term, clipped_term)
        weighted = terms * fork * keep
        count = float(keep.sum().item())
        pg_tokens += int(count)
        total_kept += count
        if count > 0:
            weighted_sums.append(weighted.sum())
            sample_means.append(weighted.sum() / count)
        echo_mask = torch.tensor(
            [1 if v else 0 for v in _aligned_values(sample.get("echo_obs_masks"), n, offset, 0.0)],
            dtype=torch.float32,
        )
        rltl_mask = torch.tensor(
            [1 if v else 0 for v in _aligned_values(sample.get("rltl_insight_masks"), n, offset, 0.0)],
            dtype=torch.float32,
        )
        echo_count += int(echo_mask.sum().item())
        rltl_count += int(rltl_mask.sum().item())
        if echo_mask.sum() > 0:
            chunk = ((-logp) * echo_mask).sum()
            echo_sum_t = chunk if echo_sum_t is None else echo_sum_t + chunk
        if rltl_mask.sum() > 0:
            chunk = ((-logp) * rltl_mask).sum()
            rltl_sum_t = chunk if rltl_sum_t is None else rltl_sum_t + chunk
    if sample_mean:
        pg_loss = torch.stack(sample_means).mean() if sample_means else torch.tensor(0.0)
    elif weighted_sums and total_kept > 0:
        pg_loss = torch.stack(weighted_sums).sum() / total_kept
    else:
        pg_loss = torch.tensor(0.0)
    # Global token-weighted CE means, matching the pure-python path.
    echo_ce_t = (echo_sum_t / echo_count) if echo_sum_t is not None and echo_count else torch.tensor(0.0)
    rltl_ce_t = (rltl_sum_t / rltl_count) if rltl_sum_t is not None and rltl_count else torch.tensor(0.0)
    echo_loss_t = echo_coef * echo_ce_t
    rltl_loss_t = rltl_coef * rltl_ce_t
    total = pg_loss + echo_loss_t + rltl_loss_t
    metrics = {
        "pg_loss": float(pg_loss.detach().item()),
        "echo_loss": float(echo_loss_t.detach().item()),
        "echo_ce": float(echo_ce_t.detach().item()),
        "rltl_loss": float(rltl_loss_t.detach().item()),
        "rltl_ce": float(rltl_ce_t.detach().item()),
        "total_loss": float(total.detach().item()),
        "echo_tokens": float(echo_count),
        "rltl_tokens": float(rltl_count),
        "pg_tokens": float(pg_tokens),
    }
    return total, metrics


def _split_packed_logits(logits: Any, samples: list[dict[str, Any]]) -> Any:
    """Split a packed ``[1, T, V]`` logits tensor/row list per sample.

    Two packed layouts are handled: response-only packing (``T`` equals the
    summed response lengths) and Miles total-length packing (``T`` equals
    the summed ``total_lengths``; each sample's response slice is the
    trailing ``response_length`` positions of its segment). Anything else
    is returned unchanged (per-sample rows are offset-aligned downstream).
    """
    if len(samples) <= 1:
        return logits
    resp_lengths = [len(s["tokens"]) for s in samples]
    total_lengths = [
        int(s.get("total_length") or len(s["tokens"])) for s in samples
    ]
    resp_total = sum(resp_lengths)
    total_total = sum(total_lengths)
    if _is_tensor(logits):
        if logits.dim() == 3 and int(logits.shape[0]) == 1:
            packed_len = int(logits.shape[1])
            if packed_len == resp_total:
                parts, offset = [], 0
                for length in resp_lengths:
                    parts.append(logits[0, offset : offset + length])
                    offset += length
                return parts
            if packed_len == total_total:
                parts, offset = [], 0
                for sample, tot, resp in zip(samples, total_lengths, resp_lengths):
                    segment = logits[0, offset : offset + tot]
                    parts.append(segment[tot - resp:] if resp else segment[:0])
                    offset += tot
                return parts
        return logits
    if isinstance(logits, Sequence) and not isinstance(logits, (str, bytes)):
        if len(logits) == 1 and isinstance(logits[0], Sequence):
            packed_len = len(logits[0])
            if packed_len == resp_total:
                parts, offset = [], 0
                for length in resp_lengths:
                    parts.append(logits[0][offset : offset + length])
                    offset += length
                return parts
            if packed_len == total_total:
                parts, offset = [], 0
                for tot, resp in zip(total_lengths, resp_lengths):
                    segment = logits[0][offset : offset + tot]
                    parts.append(segment[tot - resp:] if resp else [])
                    offset += tot
                return parts
    return logits


def up_echo_loss(
    args: Any = None,
    batch: Any = None,
    logits: Any = None,
    sum_of_sample_mean: Any = None,
) -> tuple[Any, dict[str, float]]:
    """Miles custom-loss hook: UP-GRPO + ECHO + RLTL;DR (see module docs)."""
    eps_clip = float(_arg(args, "eps_clip", "clip_eps", default=CLIP_EPS))
    echo_coef = float(_arg(args, "echo_coef", "echo_loss_coef", default=ECHO_COEF))
    rltl_coef = float(_arg(args, "rltl_coef", "rltl_loss_coef", default=RLTL_COEF))
    rs_veto = float(_arg(args, "rs_veto_threshold", "rs_veto", default=RS_VETO))
    if isinstance(batch, Mapping):
        samples = _samples_from_mapping(batch)
    else:
        samples = _coerce_samples(batch)
    if logits is None:
        return 0.0, {
            "pg_loss": 0.0,
            "echo_loss": 0.0,
            "echo_ce": 0.0,
            "rltl_loss": 0.0,
            "rltl_ce": 0.0,
            "total_loss": 0.0,
            "echo_tokens": 0.0,
            "rltl_tokens": 0.0,
            "pg_tokens": 0.0,
        }
    if callable(sum_of_sample_mean):
        sample_mean = True
    elif sum_of_sample_mean is None:
        sample_mean = True
    else:
        sample_mean = bool(sum_of_sample_mean)
    logits = _split_packed_logits(logits, samples)
    if _is_tensor(logits) or (
        isinstance(logits, (list, tuple)) and logits and _is_tensor(logits[0])
    ):
        return _torch_loss(
            samples,
            logits,
            eps_clip=eps_clip,
            echo_coef=echo_coef,
            rltl_coef=rltl_coef,
            rs_veto=rs_veto,
            sample_mean=sample_mean,
        )
    return _pure_loss(
        samples,
        logits,
        eps_clip=eps_clip,
        echo_coef=echo_coef,
        rltl_coef=rltl_coef,
        rs_veto=rs_veto,
        sample_mean=sample_mean,
    )
