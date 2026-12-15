"""Open-source defensive/agentic harness for the research scaffold.

Tools run only against local, explicitly authorized paths. Defaults disable
network access and strip untrusted markup before text reaches an agent.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = [
    "attack_graph",
    "auth_evidence",
    "compaction",
    "dispatcher",
    "hostile_triager",
    "ltp",
    "oob_server",
    "sanitizer",
    "scope_guard",
    "tvcache",
    "tools",
]
