"""Blueprint-path shim: ``rl.hooks`` re-exports ``trainer.hooks``.

The canonical implementation is ``trainer/hooks.py`` (the path the launch
script uses for ``--custom-megatron-post-save-hook-path``). This module gives
callers that spell the hook as ``rl.hooks.async_upload_to_s3`` — the shape the
design notes use — the same objects without duplicating the upload logic.
"""

from __future__ import annotations

import sys
from pathlib import Path

try:
    from trainer.hooks import (
        RollingCheckpointHook,
        S3UploadConfig,
        UploadReport,
        async_upload_to_s3,
    )
except Exception:  # pragma: no cover - repo-root import fallback
    _rl_dir = str(Path(__file__).resolve().parent)
    if _rl_dir not in sys.path:
        sys.path.insert(0, _rl_dir)
    from trainer.hooks import (
        RollingCheckpointHook,
        S3UploadConfig,
        UploadReport,
        async_upload_to_s3,
    )

__all__ = [
    "RollingCheckpointHook",
    "S3UploadConfig",
    "UploadReport",
    "async_upload_to_s3",
]
