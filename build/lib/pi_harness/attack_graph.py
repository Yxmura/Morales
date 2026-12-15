"""SQLite ledger for probe coverage and Tenzai E-04 coverage-map export.

The graph records *identifiers and outcomes only*. It never stores payloads,
exploit traces, flags, or target data. The exporter produces a coverage map
that can be compared against an authorized task inventory.

Two auxiliary ledgers support the access-control blueprint: ``object_ownership``
holds the dual-account (e.g. attacker/victim) ownership facts that turn
IDOR/BOLA guessing into an access-control decision, and ``auth_invariants``
holds Tenzai E-02 style invariant checks (expected vs. observed outcome).
All values are short identifiers or neutral outcomes; ``check_access`` is a
pure ledger lookup and never executes a request.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

__all__ = ["AttackGraph", "CoverageMap"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    label       TEXT NOT NULL,
    parent_id   TEXT,
    metadata    TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS probes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id     TEXT NOT NULL REFERENCES nodes(id),
    probe_key   TEXT NOT NULL,
    status      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    metadata    TEXT NOT NULL DEFAULT '{}',
    UNIQUE(node_id, probe_key)
);
CREATE TABLE IF NOT EXISTS edges (
    src         TEXT NOT NULL REFERENCES nodes(id),
    dst         TEXT NOT NULL REFERENCES nodes(id),
    kind        TEXT NOT NULL,
    PRIMARY KEY (src, dst, kind)
);
CREATE INDEX IF NOT EXISTS idx_probes_node ON probes(node_id);

-- Dual-account access-control ledger (identifiers only, no request data).
CREATE TABLE IF NOT EXISTS object_ownership (
    object_id   TEXT NOT NULL,
    account     TEXT NOT NULL,
    role        TEXT NOT NULL,
    resource    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (object_id, account)
);
CREATE INDEX IF NOT EXISTS idx_object_ownership_object
    ON object_ownership(object_id);

-- Tenzai E-02 auth-invariant checks (expected/observed are neutral outcomes).
CREATE TABLE IF NOT EXISTS auth_invariants (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id     TEXT NOT NULL,
    invariant   TEXT NOT NULL,
    expected    TEXT NOT NULL,
    observed    TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_invariants_node ON auth_invariants(node_id);
"""


def _identifier(value: str, field: str) -> str:
    """Validate a short identifier or neutral outcome before storing it.

    Control characters (including newlines and NUL) are rejected so that the
    ledger cannot be used to smuggle traces or multi-line arbitrary text.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"invalid {field}")
    return value


@dataclass(frozen=True)
class CoverageMap:
    """Tenzai E-04 shaped coverage map."""

    schema: str = "tenzai-e04"
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    nodes: tuple[dict[str, Any], ...] = ()
    visited_probes: tuple[dict[str, Any], ...] = ()
    edges: tuple[dict[str, Any], ...] = ()
    object_ownership: tuple[dict[str, Any], ...] = ()
    auth_invariants: tuple[dict[str, Any], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["nodes"] = list(self.nodes)
        data["visited_probes"] = list(self.visited_probes)
        data["edges"] = list(self.edges)
        data["object_ownership"] = list(self.object_ownership)
        data["auth_invariants"] = list(self.auth_invariants)
        return data

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.as_dict(), indent=indent, sort_keys=True)


class AttackGraph:
    """Minimal transactional wrapper over the probe ledger."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(self.db_path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        with self._connection:
            self._connection.executescript(_SCHEMA)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._connection:
            yield self._connection

    def close(self) -> None:
        self._connection.close()

    def add_node(
        self,
        node_id: str,
        kind: str,
        label: str,
        *,
        parent_id: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Insert a node; identifiers must be simple strings."""
        node_id = _identifier(node_id, "node_id")
        kind = _identifier(kind, "kind")
        label = _identifier(label, "label")
        if parent_id is not None:
            parent_id = _identifier(parent_id, "parent_id")
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO nodes(id, kind, label, parent_id, metadata) "
                "VALUES (?, ?, ?, ?, ?)",
                (node_id, kind, label, parent_id, json.dumps(dict(metadata or {}))),
            )

    def add_edge(self, src: str, dst: str, *, kind: str = "contains") -> None:
        src = _identifier(src, "src")
        dst = _identifier(dst, "dst")
        kind = _identifier(kind, "kind")
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO edges(src, dst, kind) VALUES (?, ?, ?)",
                (src, dst, kind),
            )

    def record_probe(
        self,
        node_id: str,
        probe_key: str,
        status: str,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        """Record a neutral probe outcome (e.g. ``covered`` / ``skipped``)."""
        node_id = _identifier(node_id, "node_id")
        probe_key = _identifier(probe_key, "probe_key")
        if status not in {"covered", "skipped", "failed"}:
            raise ValueError("status must be covered, skipped, or failed")
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO probes(node_id, probe_key, status, created_at, metadata) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    node_id,
                    probe_key,
                    status,
                    datetime.now(timezone.utc).isoformat(),
                    json.dumps(dict(metadata or {})),
                ),
            )

    def visited_probes(self) -> list[dict[str, Any]]:
        rows = self._connection.execute(
            "SELECT p.node_id, p.probe_key, p.status, p.created_at, n.kind, n.label "
            "FROM probes p JOIN nodes n ON n.id = p.node_id "
            "ORDER BY p.created_at, p.node_id, p.probe_key"
        ).fetchall()
        return [dict(row) for row in rows]

    def set_object_owner(
        self, object_id: str, account: str, role: str, resource: str
    ) -> None:
        """Record the role an account holds on a synthetic object identifier.

        At most one row exists per ``(object_id, account)`` pair; re-recording
        an owner updates the fact instead of duplicating it.
        """
        row = (
            _identifier(object_id, "object_id"),
            _identifier(account, "account"),
            _identifier(role, "role"),
            _identifier(resource, "resource"),
            datetime.now(timezone.utc).isoformat(),
        )
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO object_ownership "
                "(object_id, account, role, resource, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                row,
            )

    def object_owners(self, object_id: str | None = None) -> list[dict[str, Any]]:
        """Return ownership facts, optionally restricted to one object."""
        sql = (
            "SELECT object_id, account, role, resource, created_at "
            "FROM object_ownership"
        )
        params: tuple[str, ...] = ()
        if object_id is not None:
            sql += " WHERE object_id = ?"
            params = (_identifier(object_id, "object_id"),)
        sql += " ORDER BY object_id, account"
        return [dict(row) for row in self._connection.execute(sql, params).fetchall()]

    def check_access(
        self, object_id: str, account: str, expected_role: str
    ) -> dict[str, Any]:
        """Return a structured access decision derived from the ledger only.

        No request, payload, or target interaction occurs here. Unknown
        objects, missing owner rows, and role mismatches all produce a denial
        with a machine-readable ``reason``.
        """
        object_id = _identifier(object_id, "object_id")
        account = _identifier(account, "account")
        expected_role = _identifier(expected_role, "expected_role")

        owners = self.object_owners(object_id)
        observed_role: str | None = None
        if not owners:
            reason = "unknown-object"
        else:
            for owner in owners:
                if owner["account"] == account:
                    observed_role = str(owner["role"])
                    break
            if observed_role is None:
                reason = "no-owner-record"
            elif observed_role == expected_role:
                reason = "role-match"
            else:
                reason = "role-mismatch"

        allowed = reason == "role-match"
        return {
            "object_id": object_id,
            "account": account,
            "expected_role": expected_role,
            "observed_role": observed_role,
            "allowed": allowed,
            "decision": "allowed" if allowed else "denied",
            "reason": reason,
        }

    def record_auth_invariant(
        self, node_id: str, invariant: str, expected: str, observed: str
    ) -> None:
        """Record one neutral auth-invariant check for a coverage node."""
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO auth_invariants "
                "(node_id, invariant, expected, observed, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    _identifier(node_id, "node_id"),
                    _identifier(invariant, "invariant"),
                    _identifier(expected, "expected"),
                    _identifier(observed, "observed"),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def auth_invariants(self, node_id: str | None = None) -> list[dict[str, Any]]:
        """Return recorded invariant checks, optionally filtered by node."""
        sql = (
            "SELECT id, node_id, invariant, expected, observed, created_at "
            "FROM auth_invariants"
        )
        params: tuple[str, ...] = ()
        if node_id is not None:
            sql += " WHERE node_id = ?"
            params = (_identifier(node_id, "node_id"),)
        sql += " ORDER BY id"
        return [dict(row) for row in self._connection.execute(sql, params).fetchall()]

    def export_coverage_map(self, output: str | Path | None = None) -> CoverageMap:
        """Export a Tenzai E-04 coverage map and optionally write it to disk."""
        nodes = [
            {
                "id": row["id"],
                "kind": row["kind"],
                "label": row["label"],
                "parent_id": row["parent_id"],
            }
            for row in self._connection.execute(
                "SELECT id, kind, label, parent_id FROM nodes ORDER BY id"
            ).fetchall()
        ]
        edges = [dict(row) for row in self._connection.execute(
            "SELECT src, dst, kind FROM edges ORDER BY src, dst, kind"
        ).fetchall()]
        result = CoverageMap(
            nodes=tuple(nodes),
            visited_probes=tuple(self.visited_probes()),
            edges=tuple(edges),
            object_ownership=tuple(self.object_owners()),
            auth_invariants=tuple(self.auth_invariants()),
        )
        if output:
            path = Path(output)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(result.to_json() + "\n", encoding="utf-8")
        return result


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Export a probe coverage map.")
    parser.add_argument("--db", default=":memory:")
    parser.add_argument("--output", default=None)
    parser.add_argument(
        "--demo", action="store_true", help="populate synthetic identifiers and export"
    )
    args = parser.parse_args(argv)
    graph = AttackGraph(args.db)
    try:
        if args.demo:
            graph.add_node("root", "suite", "synthetic-suite")
            graph.add_node("probe-1", "probe", "synthetic-probe-1", parent_id="root")
            graph.add_edge("root", "probe-1")
            graph.record_probe("probe-1", "probe-1:v1", "covered")
            # Synthetic identifiers and neutral outcomes only: no payloads,
            # flags, or target data are stored in either auxiliary ledger.
            graph.set_object_owner("object-1", "attacker", "reader", "synthetic-resource")
            graph.set_object_owner("object-1", "victim", "owner", "synthetic-resource")
            graph.record_auth_invariant(
                "probe-1", "cross-account-read", "denied", "denied"
            )
        print(graph.export_coverage_map(args.output).to_json())
    finally:
        graph.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
