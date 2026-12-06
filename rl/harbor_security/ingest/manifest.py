"""Load a JSONL manifest of TaskRecord payloads, failing with the line number."""

from __future__ import annotations

import json
from pathlib import Path

from morales.schema import SchemaError, TaskRecord

__all__ = ["load_manifest"]


def load_manifest(path: Path) -> list[TaskRecord]:
    records: list[TaskRecord] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise ValueError(f"cannot read {path}: {error}") from error

    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as error:
            raise ValueError(f"{path}:{number}: invalid JSON: {error}") from error
        try:
            records.append(TaskRecord.from_metadata(payload))
        except SchemaError as error:
            raise ValueError(f"{path}:{number}: {error}") from error
    return records
