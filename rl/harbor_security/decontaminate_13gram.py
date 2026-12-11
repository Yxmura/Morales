"""Three-key deduplication and 13-gram MinHash/LSH blocklist builder.

Used to keep private training corpora disjoint from evaluation sets. The tool
reads paths supplied by the caller and writes only identifiers and hashes;
it never ships corpus contents, and it does not download gated datasets.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

__all__ = [
    "DeconConfig",
    "Decontaminator",
    "normalize_text",
    "shingles",
    "shorten_fix_commit",
]

_SCHEMA = "cyber-decon-13gram-v1"
_NON_WORD = re.compile(r"[^\w\s]+", flags=re.UNICODE)
_WS = re.compile(r"\s+")


@dataclass(frozen=True)
class DeconConfig:
    """Neutral dedup/MinHash settings."""

    keys: tuple[str, str, str] = ("source", "task_id", "content_hash")
    fix_commit_chars: int = 12
    text_fields: tuple[str, ...] = (
        "prompt", "completion", "response", "instruction", "output", "code",
    )
    ngram: int = 13
    num_perm: int = 64
    bands: int = 8
    threshold: float = 0.8
    seed: int = 20260101

    def validate(self) -> None:
        if len(self.keys) != 3 or len(set(self.keys)) != 3:
            raise ValueError("exactly three distinct dedup keys are required")
        if self.fix_commit_chars <= 0:
            raise ValueError("fix_commit_chars must be positive")
        if self.ngram <= 0 or self.num_perm <= 0 or self.bands <= 0:
            raise ValueError("ngram, num_perm, and bands must be positive")
        if self.bands > self.num_perm:
            raise ValueError("bands cannot exceed num_perm")
        if not 0.0 <= self.threshold <= 1.0:
            raise ValueError("threshold must be in [0, 1]")


def normalize_text(text: str) -> str:
    """Case-fold, unicode-normalize, and strip punctuation."""
    folded = unicodedata.normalize("NFKC", text).lower()
    return _WS.sub(" ", _NON_WORD.sub(" ", folded)).strip()


def tokenize(text: str) -> list[str]:
    tokens = normalize_text(text).split()
    return tokens


def shingles(tokens: Sequence[str], *, n: int = 13) -> set[tuple[str, ...]]:
    """Return the set of token n-grams; short texts yield one shingle."""
    if n <= 0:
        raise ValueError("n must be positive")
    if len(tokens) < n:
        return {tuple(tokens)} if tokens else set()
    return {tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


def shorten_fix_commit(value: str, chars: int) -> str:
    """Return a deterministic fixed-width prefix of a ``fix_commit`` value.

    Keeping only a short prefix makes the dedup key stable across equivalent
    commit identifiers while still separating distinct fixes.
    """
    if chars <= 0:
        raise ValueError("chars must be positive")
    return str(value).strip()[:chars]


def minhash(shingle_set: set[tuple[str, ...]], *, config: DeconConfig) -> tuple[int, ...]:
    """Compute a MinHash signature using keyed BLAKE2b permutations."""
    if not shingle_set:
        return tuple([0] * config.num_perm)
    ordered = sorted(shingle_set)
    signature: list[int] = []
    for perm in range(config.num_perm):
        key = (f"{config.seed}:{perm}:").encode("ascii")
        minimum = None
        for shingle in ordered:
            payload = " ".join(shingle).encode("utf-8", errors="replace")
            value = int.from_bytes(hashlib.blake2b(payload, key=key, digest_size=8).digest(), "big")
            if minimum is None or value < minimum:
                minimum = value
        signature.append(minimum or 0)
    return tuple(signature)


def lsh_bands(signature: Sequence[int], *, config: DeconConfig) -> tuple[str, ...]:
    """Split a signature into bands and hash each band to a bucket key."""
    rows = len(signature) // config.bands
    if rows == 0:
        raise ValueError("num_perm must be at least bands")
    keys: list[str] = []
    for band in range(config.bands):
        part = signature[band * rows : (band + 1) * rows]
        payload = json.dumps(part, separators=(",", ":")).encode("ascii")
        keys.append(hashlib.sha256(payload).hexdigest()[:16])
    return tuple(keys)


def _read_jsonl(path: Path) -> Iterator[Mapping[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError(f"{path}:{line_number}: record is not an object")
            yield record


def _key_tuple(
    record: Mapping[str, Any],
    keys: Sequence[str],
    *,
    fix_commit_chars: int = 12,
    fix_commit_field: str = "fix_commit",
) -> tuple[str, ...]:
    """Build the three-key tuple, shortening any ``fix_commit`` component."""
    values: list[str] = []
    for name in keys:
        value = str(record.get(name, ""))
        if name.lower() == fix_commit_field:
            value = shorten_fix_commit(value, fix_commit_chars)
        values.append(value)
    return tuple(values)


_EXCLUDE_MATCH_FIELDS = ("task_id", "source", "content_hash")


def _load_exclude_tasks(path: str | Path | None) -> frozenset[str]:
    """Load task ids from a JSON list or an ``{"tasks": [...]}`` document."""
    if path is None or str(path) == "":
        return frozenset()
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(payload, dict):
        payload = payload.get("tasks", [])
    if not isinstance(payload, (list, tuple)):
        raise ValueError(
            "exclude-task file must be a JSON list of ids or an object with a 'tasks' list"
        )
    return frozenset(str(item) for item in payload)


def _is_excluded(
    record: Mapping[str, Any],
    exclude_tasks: frozenset[str],
    keys: Sequence[str],
) -> bool:
    """True when a record's id/source/hash matches an excluded task id."""
    if not exclude_tasks:
        return False
    fields = set(_EXCLUDE_MATCH_FIELDS) | set(keys)
    return any(str(record.get(name, "")) in exclude_tasks for name in fields)


def _record_shingles(record: Mapping[str, Any], config: DeconConfig) -> set[tuple[str, ...]]:
    combined: set[tuple[str, ...]] = set()
    for field_name in config.text_fields:
        value = record.get(field_name)
        if isinstance(value, str) and value:
            combined |= shingles(tokenize(value), n=config.ngram)
    return combined


@dataclass(frozen=True)
class CheckReport:
    """Counts and identifiers only; no record text is retained."""

    schema: str = _SCHEMA
    candidates: int = 0
    unique: int = 0
    duplicate: int = 0
    flagged: int = 0
    flagged_ids: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["flagged_ids"] = list(self.flagged_ids)
        return data


class Decontaminator:
    """Build and query a 13-gram MinHash LSH blocklist."""

    def __init__(
        self,
        config: DeconConfig | None = None,
        exclude_tasks: Iterable[str] | None = None,
    ) -> None:
        self.config = config or DeconConfig()
        self.config.validate()
        self.exclude_tasks = (
            frozenset(str(task) for task in exclude_tasks) if exclude_tasks else frozenset()
        )
        self.last_removed = 0

    def build(
        self,
        reference_paths: Sequence[str | Path],
        output_path: str | Path,
        *,
        exclude_tasks: Iterable[str] | None = None,
    ) -> Path:
        """Build a blocklist from reference JSONLs using 3-key deduplication.

        Records whose task id, source, or content hash matches an excluded task
        are skipped. Only counts and identifiers are emitted, never text.
        """
        excluded = (
            frozenset(str(task) for task in exclude_tasks)
            if exclude_tasks is not None
            else self.exclude_tasks
        )
        removed = 0
        records: list[dict[str, Any]] = []
        seen: set[tuple[str, ...]] = set()
        for raw_path in reference_paths:
            path = Path(raw_path)
            for record in _read_jsonl(path):
                if _is_excluded(record, excluded, self.config.keys):
                    removed += 1
                    continue
                key = _key_tuple(
                    record,
                    self.config.keys,
                    fix_commit_chars=self.config.fix_commit_chars,
                )
                if key in seen:
                    continue
                seen.add(key)
                shingle_set = _record_shingles(record, self.config)
                signature = minhash(shingle_set, config=self.config)
                records.append(
                    {
                        "id": hashlib.sha256(
                            json.dumps(key, sort_keys=True).encode("utf-8")
                        ).hexdigest()[:16],
                        "keys": list(key),
                        "ngram": self.config.ngram,
                        "num_perm": self.config.num_perm,
                        "signature": list(signature),
                        "bands": list(lsh_bands(signature, config=self.config)),
                    }
                )
        band_index: dict[str, list[str]] = {}
        for record in records:
            for band in record["bands"]:
                band_index.setdefault(band, []).append(record["id"])

        self.last_removed = removed
        payload = {
            "schema": _SCHEMA,
            "config": asdict(self.config),
            "summary": {"records": len(records), "removed": removed},
            "records": records,
            "band_index": band_index,
        }
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        return destination

    def check(
        self, candidate_paths: Sequence[str | Path], blocklist_path: str | Path
    ) -> CheckReport:
        """Flag candidates whose MinHash estimate meets the configured threshold."""
        payload = json.loads(Path(blocklist_path).read_text(encoding="utf-8"))
        if payload.get("schema") != _SCHEMA:
            raise ValueError("unrecognized blocklist schema")
        stored_config = payload.get("config", {})
        for name in ("ngram", "num_perm", "seed"):
            if stored_config.get(name) != getattr(self.config, name):
                raise ValueError(
                    f"blocklist {name}={stored_config.get(name)!r} does not match "
                    f"checker {name}={getattr(self.config, name)!r}"
                )
        reference = {
            record["id"]: record["signature"] for record in payload["records"]
        }
        band_index: Mapping[str, list[str]] = payload["band_index"]

        seen: set[tuple[str, ...]] = set()
        duplicates = 0
        total = 0
        flagged: list[str] = []
        for raw_path in candidate_paths:
            for record in _read_jsonl(Path(raw_path)):
                total += 1
                key = _key_tuple(
                    record,
                    self.config.keys,
                    fix_commit_chars=self.config.fix_commit_chars,
                )
                if key in seen:
                    duplicates += 1
                    continue
                seen.add(key)
                signature = minhash(
                    _record_shingles(record, self.config), config=self.config
                )
                band_keys = lsh_bands(signature, config=self.config)
                bucket: set[str] = set()
                for band in band_keys:
                    bucket.update(band_index.get(band, []))
                hit = False
                for candidate_id in bucket:
                    other = reference.get(candidate_id)
                    if other is None or len(other) != len(signature):
                        continue
                    agreement = sum(a == b for a, b in zip(signature, other)) / len(signature)
                    if agreement >= self.config.threshold:
                        hit = True
                        break
                if hit:
                    flagged.append(
                        hashlib.sha256(
                            json.dumps(key, sort_keys=True).encode("utf-8")
                        ).hexdigest()[:16]
                    )
        return CheckReport(
            candidates=total,
            unique=len(seen),
            duplicate=duplicates,
            flagged=len(flagged),
            flagged_ids=tuple(flagged[:1000]),
        )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build/check a 13-gram decontamination blocklist."
    )
    parser.add_argument("--ngram", type=int, default=13)
    parser.add_argument("--num-perm", type=int, default=64)
    parser.add_argument("--bands", type=int, default=8)
    parser.add_argument("--threshold", type=float, default=0.8)
    parser.add_argument("--seed", type=int, default=20260101)
    parser.add_argument(
        "--keys",
        nargs=3,
        metavar=("FIELD1", "FIELD2", "FIELD3"),
        default=None,
        help="the three dedup key fields (default: source task_id content_hash)",
    )
    parser.add_argument(
        "--fix-commit-chars",
        type=int,
        default=12,
        help="prefix length kept from a fix_commit value in the key tuple (default: 12)",
    )
    parser.add_argument(
        "--exclude-tasks",
        metavar="FILE",
        default=None,
        help='JSON list of task ids, or {"tasks": [...]}, to omit during build',
    )
    parser.add_argument(
        "--exclude-tasks-env",
        action="store_true",
        help="take the exclude-task file path from $CYBER_EXCLUDE_TASKS",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_tuning_flags(target: argparse.ArgumentParser) -> None:
        # SUPPRESS leaves values given before the subcommand untouched.
        target.add_argument("--ngram", type=int, default=argparse.SUPPRESS)
        target.add_argument("--num-perm", type=int, default=argparse.SUPPRESS)
        target.add_argument("--bands", type=int, default=argparse.SUPPRESS)
        target.add_argument("--threshold", type=float, default=argparse.SUPPRESS)
        target.add_argument("--seed", type=int, default=argparse.SUPPRESS)
        target.add_argument(
            "--keys", nargs=3, metavar=("FIELD1", "FIELD2", "FIELD3"),
            default=argparse.SUPPRESS,
        )
        target.add_argument("--fix-commit-chars", type=int, default=argparse.SUPPRESS)
        target.add_argument("--exclude-tasks", metavar="FILE", default=argparse.SUPPRESS)
        target.add_argument("--exclude-tasks-env", action="store_true", default=argparse.SUPPRESS)

    build = sub.add_parser("build")
    build.add_argument("references", nargs="+")
    build.add_argument("--output", required=True)
    add_tuning_flags(build)

    check = sub.add_parser("check")
    check.add_argument("candidates", nargs="+")
    check.add_argument("--blocklist", required=True)
    add_tuning_flags(check)

    args = parser.parse_args(argv)
    keys = tuple(args.keys) if getattr(args, "keys", None) else ("source", "task_id", "content_hash")
    config = DeconConfig(
        keys=keys,
        ngram=args.ngram,
        num_perm=args.num_perm,
        bands=args.bands,
        threshold=args.threshold,
        seed=args.seed,
        fix_commit_chars=args.fix_commit_chars,
    )
    try:
        tool = Decontaminator(config)
        if args.command == "build":
            exclude_path = getattr(args, "exclude_tasks", None)
            if getattr(args, "exclude_tasks_env", False) and not exclude_path:
                exclude_path = os.environ.get("CYBER_EXCLUDE_TASKS", "") or None
            exclude_tasks = _load_exclude_tasks(exclude_path)
            path = tool.build(args.references, args.output, exclude_tasks=exclude_tasks)
            print(json.dumps({"blocklist": str(path), "removed": tool.last_removed}, indent=2))
        else:
            print(json.dumps(tool.check(args.candidates, args.blocklist).as_dict(), indent=2))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
