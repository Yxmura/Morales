#!/usr/bin/env python3
"""Generate the inline TE BF16 indexer YAML consumed by ``miles.train``.

"TE" denotes the token-efficient BF16 index used to bucket and deduplicate a
token stream before policy rollouts. This module emits *configuration only*:
it never opens a private corpus, reads weights, or contacts a network service.

The emitted document is JSON, which is a valid YAML 1.2 subset, so it can be
pasted inline into a launch command without requiring PyYAML at runtime.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping

_ALLOWED_DTYPES = ("bfloat16", "bf16", "float16", "float32")
_DEFAULT_CACHE = "CYBER_INDEX_CACHE"


@dataclass(frozen=True)
class IndexerConfig:
    """Neutral defaults for the BF16 token index.

    Tuned values (bucket sizes, MinHash permutations, thresholds) are private
    and must be supplied explicitly via ``--from-json`` or the environment.
    No value here points at a real dataset or endpoint.
    """

    name: str = "te-bf16-indexer"
    dtype: str = "bfloat16"
    shard_count: int = 8
    replica_count: int = 1
    bucket_tokens: int = 4096
    max_doc_len: int = 8192
    hash_seed: int = 20260101
    minhash_perms: int = 64
    lsh_bands: int = 8
    dedup_keys: tuple[str, ...] = field(
        default=("source", "task_id", "content_hash")
    )
    cache_dir: str = "${CYBER_INDEX_CACHE:-/tmp/cyber-index}"
    offline: bool = True
    allow_network: bool = False
    # Bible 5.1: keep the indexer's linear weight projection in BF16.
    te_precision_scope: str = "*.self_attention.indexer.linear_weights_proj"
    indexer_linear_weights_proj_dtype: str = "bfloat16"

    def validate(self) -> None:
        """Raise ``ValueError`` for structurally invalid configuration."""
        if self.dtype not in _ALLOWED_DTYPES:
            raise ValueError(f"dtype must be one of {_ALLOWED_DTYPES}")
        if self.indexer_linear_weights_proj_dtype not in _ALLOWED_DTYPES:
            raise ValueError("indexer_linear_weights_proj_dtype must be a supported dtype")
        if not self.te_precision_scope or "*" not in self.te_precision_scope:
            raise ValueError("te_precision_scope must be a glob pattern")
        positive = {
            "shard_count": self.shard_count,
            "replica_count": self.replica_count,
            "bucket_tokens": self.bucket_tokens,
            "max_doc_len": self.max_doc_len,
            "minhash_perms": self.minhash_perms,
            "lsh_bands": self.lsh_bands,
        }
        for key, value in positive.items():
            if not isinstance(value, int) or value <= 0:
                raise ValueError(f"{key} must be a positive integer")
        if self.lsh_bands > self.minhash_perms:
            raise ValueError("lsh_bands cannot exceed minhash_perms")
        if not self.dedup_keys or len(self.dedup_keys) != len(set(self.dedup_keys)):
            raise ValueError("dedup_keys must be a non-empty unique sequence")
        if self.offline and self.allow_network:
            raise ValueError("offline=True is incompatible with allow_network=True")

    def to_mapping(self) -> dict[str, Any]:
        """Return a JSON-serializable mapping of the configuration."""
        self.validate()
        data = asdict(self)
        data["dedup_keys"] = list(self.dedup_keys)
        return data

    def to_yaml_inline(self) -> str:
        """Compact single-line YAML suitable for ``--indexer-yaml``."""
        return json.dumps(self.to_mapping(), separators=(",", ":"), sort_keys=True)

    def to_yaml_block(self) -> str:
        """Readable multi-line YAML suitable for documentation or files."""
        return json.dumps(self.to_mapping(), indent=2, sort_keys=True) + "\n"

    def to_te_precision_yaml(self) -> str:
        """Emit the Transformer-Engine precision file for Miles train.py.

        Bible Section 5.1 requires `*.self_attention.indexer.linear_weights_proj`
        to stay in BF16 while the rest of the indexer uses the configured dtype.
        The emitted mapping is JSON (valid YAML 1.2) and contains no weights.
        """
        self.validate()
        payload = {
            "schema": "te-precision-config-v1",
            "te_precision_config": {
                self.te_precision_scope: {
                    "dtype": self.indexer_linear_weights_proj_dtype,
                }
            },
            "indexer": self.to_mapping(),
        }
        return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def config_from_mapping(overrides: Mapping[str, Any]) -> IndexerConfig:
    """Build a config from a mapping, rejecting unknown keys.

    Args:
        overrides: Partial mapping of field names to values.

    Raises:
        ValueError: If a key is unknown or a value has the wrong type.
    """
    known = {f.name for f in IndexerConfig.__dataclass_fields__.values()}
    unknown = set(overrides) - known
    if unknown:
        raise ValueError(f"unknown indexer keys: {sorted(unknown)}")
    if "dedup_keys" in overrides:
        value = overrides["dedup_keys"]
        if not isinstance(value, (list, tuple)) or not all(
            isinstance(v, str) for v in value
        ):
            raise ValueError("dedup_keys must be a sequence of strings")
        overrides = dict(overrides)
        overrides["dedup_keys"] = tuple(value)
    return IndexerConfig(**overrides)  # type: ignore[arg-type]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate the inline TE BF16 indexer YAML (config only)."
    )
    parser.add_argument(
        "--pretty", action="store_true", help="emit readable multi-line YAML"
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="write YAML to this path instead of stdout",
    )
    parser.add_argument(
        "--from-json",
        type=str,
        default=os.environ.get("CYBER_INDEXER_OVERRIDES"),
        help="JSON mapping of field overrides (or set CYBER_INDEXER_OVERRIDES)",
    )
    parser.add_argument(
        "--te-precision",
        action="store_true",
        help="emit the --te-precision-config-file mapping (indexer linear_weights_proj BF16)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    overrides: dict[str, Any] = {}
    if args.from_json:
        try:
            parsed = json.loads(args.from_json)
        except json.JSONDecodeError as exc:
            print(f"invalid --from-json: {exc}", file=sys.stderr)
            return 2
        if not isinstance(parsed, dict):
            print("--from-json must decode to an object", file=sys.stderr)
            return 2
        overrides = parsed
    try:
        config = config_from_mapping(overrides)
        if args.te_precision:
            text = config.to_te_precision_yaml()
        else:
            text = config.to_yaml_block() if args.pretty else config.to_yaml_inline()
    except ValueError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(f"wrote {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text if args.pretty else text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
