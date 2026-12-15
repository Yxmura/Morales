"""Blueprint-path shim: ``rl.rewards`` re-exports ``trainer.rewards``.

The canonical reward contract lives in ``trainer/rewards.py`` (the path the
launch script already uses). This module lets Miles/blueprint callers use
the shorter ``rl.rewards`` spelling without duplicating the math.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

try:
    from trainer.rewards import *  # noqa: F401,F403
    from trainer.rewards import __all__  # noqa: F401
except Exception:  # pragma: no cover - repo-root import fallback
    _path = Path(__file__).resolve().parent / "trainer" / "rewards.py"
    _spec = importlib.util.spec_from_file_location("_morales_trainer_rewards", _path)
    _mod = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
    sys.modules[_spec.name] = _mod  # type: ignore[union-attr]
    _spec.loader.exec_module(_mod)  # type: ignore[union-attr]
    __all__ = list(_mod.__all__)  # type: ignore[attr-defined]
    for _name in __all__:
        globals()[_name] = getattr(_mod, _name)
