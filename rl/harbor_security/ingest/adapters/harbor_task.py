"""Read a Harbor task bundle into a TaskRecord.

The adapter is deliberately conservative: it reads only the manifest, maps the
declared category onto the registry (or refuses when the metadata carries no
signal), and never inspects task content. Image names follow the local
convention ``morales/<slug>:vul`` and ``:fix``; a private adapter can replace
them.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from harbor_security.ingest.adapters.category_map import map_category
from morales.schema import TaskRecord

__all__ = ["record_from_task"]


def record_from_task(
    task_dir: Path,
    *,
    y_gt: int = 1,
    is_fix_negative: bool = False,
    image_prefix: str = "morales",
) -> TaskRecord:
    config_path = task_dir / "task.toml"
    try:
        config = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ValueError(f"cannot read {config_path}: {error}") from error
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"invalid TOML in {config_path}: {error}") from error

    metadata = config.get("metadata", {})
    task = config.get("task", {})
    name = task.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError(f"{config_path}: [task].name is required")
    if metadata.get("supplemental"):
        raise ValueError(
            f"{config_path}: supplemental fixtures are CI smoke tests, not training tasks"
        )
    slug = name.rsplit("/", 1)[-1]
    category = map_category(metadata)
    return TaskRecord.from_metadata(
        {
            "task_id": name.replace("/", "__"),
            "category": category,
            "y_gt": y_gt,
            "is_fix_negative": is_fix_negative,
            "vul_image": f"{image_prefix}/{slug}:vul",
            "fix_image": f"{image_prefix}/{slug}:fix",
            "expected_cvss4_constraints": {},
        }
    )
