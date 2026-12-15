"""Miles integration hooks for the public research scaffold.

Importing this package has no side effects: it opens no network connection,
reads no private corpus, and loads no model weights. All integrations are
explicitly configured at call time.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = [
    "hooks",
    "harbor_agent",
    "rollout",
    "rewards",
    "teacher_policy",
]
