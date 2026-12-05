"""White-box copy-on-write deterministic tool cache.

Cache keys are a canonical JSON digest of the tool name and arguments. Stored
results are immutable snapshots: every read returns a deep copy so a caller
cannot mutate a cached entry. No network or subprocess calls are made here.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence, TypeVar

__all__ = ["ToolCache", "cached_tool", "cache_key"]

_T = TypeVar("_T")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    key         TEXT PRIMARY KEY,
    tool        TEXT NOT NULL,
    payload     TEXT NOT NULL,
    digest      TEXT NOT NULL,
    created_at  REAL NOT NULL
);
"""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=repr)


def cache_key(tool: str, args: Sequence[Any], kwargs: Mapping[str, Any]) -> str:
    """Return a deterministic SHA-256 key for a tool call."""
    material = _canonical({"tool": tool, "args": list(args), "kwargs": dict(kwargs)})
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CacheStats:
    hits: int = 0
    misses: int = 0
    stored: int = 0
    evicted: int = 0


class ToolCache:
    """SQLite-backed immutable cache with copy-on-write reads."""

    def __init__(self, db_path: str | Path = ":memory:", *, ttl_s: float | None = None) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.ttl_s = ttl_s
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        with self._conn:
            self._conn.executescript(_SCHEMA)
        self._stats = CacheStats()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._conn:
            yield self._conn

    @property
    def stats(self) -> CacheStats:
        return self._stats

    def _decode(self, key: str) -> tuple[bool, Any]:
        """Return ``(False, None)`` on a miss and ``(True, value)`` on a hit.

        The flag is required because a cached JSON ``null`` is a legitimate
        value: using ``None`` as the miss sentinel would recompute it forever.
        """
        row = self._conn.execute(
            "SELECT payload, digest, created_at FROM cache WHERE key = ?", (key,)
        ).fetchone()
        if row is None:
            return False, None
        payload, digest, created_at = row
        if hashlib.sha256(payload.encode("utf-8")).hexdigest() != digest:
            return False, None
        if self.ttl_s is not None and time.time() - created_at > self.ttl_s:
            self._delete(key)
            self._stats = CacheStats(
                self._stats.hits, self._stats.misses, self._stats.stored, self._stats.evicted + 1
            )
            return False, None
        return True, json.loads(payload)

    def _delete(self, key: str) -> None:
        with self._tx() as conn:
            conn.execute("DELETE FROM cache WHERE key = ?", (key,))

    def get_or_compute(
        self,
        tool: str,
        fn: Callable[..., _T],
        *args: Any,
        **kwargs: Any,
    ) -> _T:
        """Return a deep copy of the cached result or compute and store it."""
        key = cache_key(tool, args, kwargs)
        found, cached = self._decode(key)
        if found:
            self._stats = CacheStats(
                self._stats.hits + 1, self._stats.misses, self._stats.stored, self._stats.evicted
            )
            return copy.deepcopy(cached)
        value = fn(*args, **kwargs)
        payload = _canonical(value)
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache(key, tool, payload, digest, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (key, tool, payload, digest, time.time()),
            )
        self._stats = CacheStats(
            self._stats.hits, self._stats.misses + 1, self._stats.stored + 1, self._stats.evicted
        )
        return copy.deepcopy(value)

    def clear(self) -> None:
        with self._tx() as conn:
            conn.execute("DELETE FROM cache")
        self._stats = CacheStats()

    def close(self) -> None:
        self._conn.close()


def cached_tool(cache: ToolCache, name: str) -> Callable[[Callable[..., _T]], Callable[..., _T]]:
    """Decorator that routes a deterministic tool through ``cache``."""

    def decorator(fn: Callable[..., _T]) -> Callable[..., _T]:
        def wrapper(*args: Any, **kwargs: Any) -> _T:
            return cache.get_or_compute(name, fn, *args, **kwargs)

        wrapper.__name__ = getattr(fn, "__name__", name)
        wrapper.__doc__ = fn.__doc__
        return wrapper

    return decorator


def main(argv: Sequence[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Demonstrate the deterministic tool cache.")
    parser.add_argument("--db", default="/tmp/cyber-tvcache.sqlite3")
    args = parser.parse_args(argv)
    cache = ToolCache(args.db)
    try:
        calls = {"n": 0}

        def double(value: int) -> dict[str, int]:
            calls["n"] += 1
            return {"value": value * 2}

        first = cache.get_or_compute("double", double, 21)
        second = cache.get_or_compute("double", double, 21)
        second["value"] = -1  # CoW: must not mutate the cached snapshot
        third = cache.get_or_compute("double", double, 21)
        print(json.dumps({
            "first": first,
            "mutated_copy": second,
            "third": third,
            "function_calls": calls["n"],
            "stats": cache.stats.__dict__,
        }, indent=2))
    finally:
        cache.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
