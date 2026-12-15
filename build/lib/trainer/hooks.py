"""Rolling asynchronous checkpoint upload hook for Miles.

The hook is a no-op unless ``CYBER_S3_BUCKET`` is set and ``enabled=True``.
Credentials are resolved through the standard boto credential chain; this
module never embeds keys. It is safe to import in a public CI environment.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

logger = logging.getLogger(__name__)

_MANIFEST_NAME = "manifest.json"


@dataclass(frozen=True)
class S3UploadConfig:
    """Configuration for rolling checkpoint uploads.

    Defaults are deliberately inert: an unset bucket disables uploads entirely.
    """

    bucket: str = field(default_factory=lambda: os.environ.get("CYBER_S3_BUCKET", ""))
    prefix: str = field(
        default_factory=lambda: os.environ.get("CYBER_S3_PREFIX", "checkpoints")
    )
    endpoint_url: str | None = field(
        default_factory=lambda: os.environ.get("CYBER_S3_ENDPOINT") or None
    )
    region: str = field(
        default_factory=lambda: os.environ.get("CYBER_S3_REGION", "us-east-1")
    )
    keep_last: int = 3
    max_retries: int = 3
    retry_base_delay: float = 0.25
    max_file_bytes: int = 8 * 1024**3

    def validate(self) -> None:
        if self.keep_last < 1:
            raise ValueError("keep_last must be >= 1")
        if self.max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if self.max_file_bytes <= 0:
            raise ValueError("max_file_bytes must be positive")


@dataclass(frozen=True)
class UploadReport:
    """Structured result of one upload attempt."""

    enabled: bool
    checkpoint: str
    uploaded: tuple[str, ...] = ()
    deleted: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    manifest_key: str | None = None
    errors: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "checkpoint": self.checkpoint,
            "uploaded": list(self.uploaded),
            "deleted": list(self.deleted),
            "skipped": list(self.skipped),
            "manifest_key": self.manifest_key,
            "errors": list(self.errors),
        }


def _sha256(path: Path, *, chunk_bytes: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_bytes), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _iter_files(root: Path) -> Iterable[Path]:
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != _MANIFEST_NAME:
            yield path


def _with_retries(operation: Any, *, retries: int, base_delay: float) -> Any:
    """Run a zero-arg callable with exponential backoff on exceptions."""
    delay = base_delay
    for attempt in range(retries + 1):
        try:
            return operation()
        except Exception:
            if attempt == retries:
                raise
            logger.warning("upload attempt %d failed; retrying in %.2fs", attempt + 1, delay)
            time.sleep(delay)
            delay *= 2
    raise AssertionError("unreachable")


class RollingCheckpointHook:
    """Callable hook that uploads a checkpoint and prunes older ones."""

    def __init__(
        self,
        config: S3UploadConfig | None = None,
        *,
        enabled: bool | None = None,
        client_factory: Any | None = None,
    ) -> None:
        self.config = config or S3UploadConfig()
        self.config.validate()
        bucket_enabled = bool(self.config.bucket)
        self.enabled = bucket_enabled if enabled is None else enabled and bucket_enabled
        self._client_factory = client_factory

    def _make_client(self) -> Any:
        if self._client_factory is not None:
            return self._client_factory()
        try:
            import boto3  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError(
                "boto3 is required for live checkpoint upload; install it or "
                "inject a client_factory"
            ) from exc
        return boto3.client(
            "s3",
            region_name=self.config.region,
            endpoint_url=self.config.endpoint_url,
        )

    def _key(self, checkpoint: Path, relative: str) -> str:
        prefix = self.config.prefix.strip("/")
        relative = Path(relative).as_posix().lstrip("/")
        return (
            f"{prefix}/{checkpoint.name}/{relative}"
            if prefix
            else f"{checkpoint.name}/{relative}"
        )

    async def __call__(
        self, checkpoint_path: str | Path, *, step: int | None = None, **_: Any
    ) -> UploadReport:
        """Upload all files under ``checkpoint_path`` and apply retention.

        Args:
            checkpoint_path: Local directory produced by the trainer.
            step: Optional global step, recorded in the manifest.
            **_: Ignored Miles metadata.

        Returns:
            An :class:`UploadReport`; never raises for upload failures when the
            hook is disabled, so public dry runs remain side-effect free.
        """
        checkpoint = Path(checkpoint_path).expanduser()
        if not self.enabled:
            return UploadReport(enabled=False, checkpoint=str(checkpoint))
        if not checkpoint.is_dir():
            return UploadReport(
                enabled=True,
                checkpoint=str(checkpoint),
                errors=(f"not a directory: {checkpoint}",),
            )

        uploaded: list[str] = []
        skipped: list[str] = []
        errors: list[str] = []
        manifest: dict[str, Any] = {
            "checkpoint": checkpoint.name,
            "step": step,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "files": {},
        }

        try:
            client = self._make_client()
        except Exception as exc:  # noqa: BLE001 - optional dependency boundary
            return UploadReport(
                enabled=True,
                checkpoint=str(checkpoint),
                errors=(f"client init failed: {exc}",),
            )

        for path in _iter_files(checkpoint):
            relative = path.relative_to(checkpoint).as_posix()
            size = path.stat().st_size
            if size > self.config.max_file_bytes:
                skipped.append(relative)
                continue
            digest = await asyncio.to_thread(_sha256, path)
            key = self._key(checkpoint, relative)
            try:
                await asyncio.to_thread(
                    lambda p=path, k=key: _with_retries(
                        lambda: client.upload_file(str(p), self.config.bucket, k),
                        retries=self.config.max_retries,
                        base_delay=self.config.retry_base_delay,
                    )
                )
            except Exception as exc:  # noqa: BLE001 - boundary of optional dep
                errors.append(f"{relative}: {exc}")
                continue
            uploaded.append(key)
            manifest["files"][relative] = {"bytes": size, "sha256": digest, "key": key}

        manifest_key = None
        if uploaded and not errors:
            manifest_key = self._key(checkpoint, _MANIFEST_NAME)
            payload = json.dumps(manifest, sort_keys=True).encode("utf-8")
            try:
                await asyncio.to_thread(
                    lambda: _with_retries(
                        lambda: client.put_object(
                            Bucket=self.config.bucket,
                            Key=manifest_key,
                            Body=payload,
                            ContentType="application/json",
                        ),
                        retries=self.config.max_retries,
                        base_delay=self.config.retry_base_delay,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"manifest: {exc}")
                manifest_key = None

        # Prune only after a complete upload and manifest. A partial upload must
        # never remove the last known-good checkpoint.
        deleted = (
            await asyncio.to_thread(self._prune, client, checkpoint.name)
            if manifest_key
            else []
        )
        return UploadReport(
            enabled=True,
            checkpoint=str(checkpoint),
            uploaded=tuple(uploaded),
            deleted=tuple(deleted),
            skipped=tuple(skipped),
            manifest_key=manifest_key,
            errors=tuple(errors),
        )

    def _prune(self, client: Any, current: str) -> list[str]:
        """Keep the current checkpoint and the newest ``keep_last`` prefixes."""
        prefix = self.config.prefix.strip("/")
        root = f"{prefix}/" if prefix else ""

        def _list(*, delimiter: str | None = None) -> list[dict[str, Any]]:
            entries: list[dict[str, Any]] = []
            token: str | None = None
            while True:
                kwargs: dict[str, Any] = {
                    "Bucket": self.config.bucket,
                    "Prefix": root,
                }
                if delimiter is not None:
                    kwargs["Delimiter"] = delimiter
                if token is not None:
                    kwargs["ContinuationToken"] = token
                response = client.list_objects_v2(**kwargs)
                key_name = "CommonPrefixes" if delimiter is not None else "Contents"
                entries.extend(response.get(key_name, []))
                token = response.get("NextContinuationToken")
                if not response.get("IsTruncated") or not token:
                    break
            return entries

        groups: list[tuple[int, str, str]] = []
        for item in _list(delimiter="/"):
            name = item.get("Prefix", "").rstrip("/").rsplit("/", 1)[-1]
            # CommonPrefixes carry no LastModified, so rank on the trailing step
            # number first and fall back to any timestamp the backend supplies.
            match = re.search(r"(\d+)(?!.*\d)", name)
            rank = int(match.group(1)) if match else -1
            stamp = item.get("LastModified")
            sort_stamp = stamp.isoformat() if hasattr(stamp, "isoformat") else str(stamp or "")
            groups.append((rank, sort_stamp, name))
        groups.sort(reverse=True)

        ordered = [name for _, _, name in groups if name != current]
        keep = {current}
        keep.update(ordered[: max(0, self.config.keep_last - 1)])

        def _keys_for(name: str) -> list[str]:
            keys: list[str] = []
            token: str | None = None
            while True:
                kwargs: dict[str, Any] = {
                    "Bucket": self.config.bucket,
                    "Prefix": f"{root}{name}/",
                }
                if token is not None:
                    kwargs["ContinuationToken"] = token
                response = client.list_objects_v2(**kwargs)
                keys.extend(obj["Key"] for obj in response.get("Contents", []))
                token = response.get("NextContinuationToken")
                if not response.get("IsTruncated") or not token:
                    break
            return keys

        deleted: list[str] = []
        for _, _, name in groups:
            if name in keep:
                continue
            keys = _keys_for(name)
            for start in range(0, len(keys), 1000):
                batch = keys[start : start + 1000]
                if not batch:
                    continue
                client.delete_objects(
                    Bucket=self.config.bucket,
                    Delete={"Objects": [{"Key": k} for k in batch], "Quiet": True},
                )
                deleted.extend(batch)
        return deleted


async def async_upload_to_s3(
    checkpoint_path: str | Path, *, step: int | None = None, **kwargs: Any
) -> dict[str, Any]:
    """Miles-compatible entry point for the rolling checkpoint hook."""
    hook = RollingCheckpointHook(**kwargs)
    report = await hook(checkpoint_path, step=step)
    return report.as_dict()


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Upload a checkpoint with rolling retention.")
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("--step", type=int, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    kwargs: dict[str, Any] = {}
    if args.dry_run:
        kwargs["enabled"] = False
    report = asyncio.run(async_upload_to_s3(args.checkpoint, step=args.step, **kwargs))
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
