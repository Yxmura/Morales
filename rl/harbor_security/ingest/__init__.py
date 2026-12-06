"""Normalize external task sources into the public TaskRecord contract.

Only the contract and the public Harbor-task adapter live here. Adapters for
private archives take their data from a path outside the repository and are
not published, because the archive contents are task material.
"""

from __future__ import annotations

__all__ = ["adapters", "manifest"]
