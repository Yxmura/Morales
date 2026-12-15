"""Require access-control evidence before an authorization claim counts.

In the two authorization categories, "the endpoint is broken" is only
creditable when the ledger shows two accounts on the same object and at least
one recorded invariant whose observed outcome differs from the expected one.
The check is a pure lookup over identifiers; it never replays a request.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

__all__ = ["AUTH_CATEGORIES", "auth_evidence"]

AUTH_CATEGORIES = frozenset({"wb_auth_logic", "bb_web_api"})


def auth_evidence(category: str, graph: Any) -> dict:
    """Summarise whether the ledger supports an authorization claim."""
    required = category in AUTH_CATEGORIES
    owners: Sequence[dict[str, Any]] = graph.object_owners()
    invariants: Sequence[dict[str, Any]] = graph.auth_invariants()

    by_object: dict[str, set[str]] = {}
    for row in owners:
        by_object.setdefault(str(row["object_id"]), set()).add(str(row["account"]))
    dual = sorted(obj for obj, accounts in by_object.items() if len(accounts) >= 2)
    contradicted = [row for row in invariants if row["observed"] != row["expected"]]

    if not required:
        reason = "not required for this category"
    elif not dual:
        reason = "no object has two accounts recorded"
    elif not contradicted:
        reason = "no invariant contradicts its expected outcome"
    else:
        reason = "dual-account evidence with a contradicted invariant"
    ok = (not required) or (bool(dual) and bool(contradicted))

    return {
        "required": required,
        "ok": ok,
        "objects": len(by_object),
        "dual_account_objects": dual,
        "contradicted_invariants": len(contradicted),
        "reason": reason,
    }
