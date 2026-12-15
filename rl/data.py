"""Back-compat shim: canonical implementation is ``morales.trace.data``.

Miles loads this module as ``rl.data`` (``rl/`` on PYTHONPATH); reuse
callers should import ``morales.trace.data`` directly.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

try:
    from morales.trace.data import *  # noqa: F401,F403
    from morales.trace.data import __all__  # noqa: F401
except Exception:  # pragma: no cover - rl/-only sys.path fallback
    _path = Path(__file__).resolve().parents[1] / "morales" / "trace" / "data.py"
    _spec = importlib.util.spec_from_file_location("_morales_trace_data", _path)
    _mod = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
    sys.modules[_spec.name] = _mod  # type: ignore[union-attr]
    _spec.loader.exec_module(_mod)  # type: ignore[union-attr]
    __all__ = list(_mod.__all__)  # type: ignore[attr-defined]
    for _name in __all__:
        globals()[_name] = getattr(_mod, _name)
