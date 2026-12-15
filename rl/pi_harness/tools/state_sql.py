"""``state_sql`` lean training tool: SQLite visited-probes / ownership ledger.

Wraps :class:`pi_harness.attack_graph.AttackGraph` (identifiers and neutral
outcomes only — never payloads, traces, or flags) behind the lean tool name
used by the training harness. ``visited_probes`` records which probes were
actually tried; ``object_ownership`` records dual-account ownership facts
for access-control checks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from pi_harness.attack_graph import AttackGraph

__all__ = ["StateSqlTool", "state_sql_tool"]


class StateSqlTool:
    """SQLite-backed agent state for the lean ``state_sql`` tool."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._graph = AttackGraph(db_path)

    def close(self) -> None:
        self._graph.close()

    def record_visit(
        self,
        node_id: str,
        probe_key: str,
        status: str = "covered",
        *,
        metadata: Mapping[str, Any] | None = None,
        label: str | None = None,
        kind: str = "probe",
    ) -> dict[str, Any]:
        """Record one visited probe (creating its node on first sight)."""
        self._graph.add_node(node_id, kind, label or node_id, metadata=metadata)
        self._graph.record_probe(node_id, probe_key, status, metadata=metadata)
        return {"ok": True, "node_id": node_id, "probe_key": probe_key, "status": status}

    def visited_probes(self) -> list[dict[str, Any]]:
        """All recorded probe visits, oldest first."""
        return self._graph.visited_probes()

    def set_owner(self, object_id: str, account: str, role: str, resource: str) -> dict[str, Any]:
        """Record an ownership fact for ``object_id``/``account``."""
        self._graph.set_object_owner(object_id, account, role, resource)
        return {
            "ok": True,
            "object_id": object_id,
            "account": account,
            "role": role,
            "resource": resource,
        }

    def owners(self, object_id: str | None = None) -> list[dict[str, Any]]:
        """Ownership facts, optionally restricted to one object."""
        return self._graph.object_owners(object_id)

    def check_access(self, object_id: str, account: str, expected_role: str) -> dict[str, Any]:
        """Ledger-only access decision (no request is ever made)."""
        return self._graph.check_access(object_id, account, expected_role)

    def coverage_map(self) -> dict[str, Any]:
        """Full coverage-map export (identifiers/outcomes only)."""
        return self._graph.export_coverage_map().as_dict()


def state_sql_tool(db_path: str | Path = ":memory:") -> StateSqlTool:
    """Construct a :class:`StateSqlTool` (in-memory by default)."""
    return StateSqlTool(db_path)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="state_sql ledger demo/export.")
    parser.add_argument("--db", default=":memory:")
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args(argv)
    tool = StateSqlTool(args.db)
    try:
        if args.demo:
            tool.record_visit("node-1", "probe-1:v1", "covered")
            tool.set_owner("object-1", "victim", "owner", "synthetic-resource")
            tool.set_owner("object-1", "attacker", "reader", "synthetic-resource")
        print(json.dumps(tool.coverage_map(), indent=2, sort_keys=True))
    finally:
        tool.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
