"""Blueprint-path shim: ``rl.rollout`` re-exports ``trainer.rollout``."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

try:
    from trainer.rollout import *  # noqa: F401,F403
    from trainer.rollout import __all__  # noqa: F401
except Exception:  # pragma: no cover - repo-root import fallback
    _path = Path(__file__).resolve().parent / "trainer" / "rollout.py"
    _spec = importlib.util.spec_from_file_location("_morales_trainer_rollout", _path)
    _mod = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
    sys.modules[_spec.name] = _mod  # type: ignore[union-attr]
    _spec.loader.exec_module(_mod)  # type: ignore[union-attr]
    __all__ = list(_mod.__all__)  # type: ignore[attr-defined]
    for _name in __all__:
        globals()[_name] = getattr(_mod, _name)
