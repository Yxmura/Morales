"""StageGate-RSI / PreVision / ForkDPO / Re:Max reward contract.

Re-exports the canonical implementation in ``rl/trainer/rewards.py`` —
preferring the canonical module instance when ``rl/`` is importable, and
loading by file path otherwise (the module is stdlib-only). Phi(s_T) stays
strictly semantic (verified sink/endpoint/OOB/state-change signals), never
command-string regexes.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

try:
    from trainer.rewards import *  # noqa: F401,F403
    from trainer.rewards import __all__  # noqa: F401
except Exception:  # pragma: no cover - repo-root import fallback
    _path = Path(__file__).resolve().parents[2] / "rl" / "trainer" / "rewards.py"
    _spec = importlib.util.spec_from_file_location("_morales_rl_contract_rewards", _path)
    _mod = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
    sys.modules[_spec.name] = _mod  # type: ignore[union-attr]
    _spec.loader.exec_module(_mod)  # type: ignore[union-attr]
    __all__ = list(_mod.__all__)  # type: ignore[attr-defined]
    for _name in __all__:
        globals()[_name] = getattr(_mod, _name)
