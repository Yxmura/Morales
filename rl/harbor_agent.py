"""Blueprint-path shim: ``rl.harbor_agent`` re-exports ``trainer.harbor_agent``."""

from __future__ import annotations

import sys
from pathlib import Path

try:
    from trainer.harbor_agent import *  # noqa: F401,F403
    from trainer.harbor_agent import __all__  # noqa: F401
except Exception:  # pragma: no cover - repo-root import fallback
    _rl_dir = str(Path(__file__).resolve().parent)
    if _rl_dir not in sys.path:
        sys.path.insert(0, _rl_dir)
    from trainer.harbor_agent import *  # noqa: F401,F403
    from trainer.harbor_agent import __all__  # noqa: F401
