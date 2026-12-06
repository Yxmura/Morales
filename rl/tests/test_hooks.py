"""Rolling checkpoint hook: no-op default, upload, manifest, retention."""

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from my_cyber.hooks import RollingCheckpointHook, S3UploadConfig


class FakeS3:
    def __init__(self):
        self.objects = {}
        self.deleted = []

    def upload_file(self, source, bucket, key):
        self.objects[key] = Path(source).read_bytes()

    def put_object(self, Bucket, Key, Body, ContentType):
        self.objects[Key] = Body

    def list_objects_v2(self, Bucket, Prefix, Delimiter=None):
        if Delimiter:
            return {"CommonPrefixes": []}
        return {
            "Contents": [
                {"Key": key} for key in self.objects if key.startswith(Prefix)
            ]
        }

    def delete_objects(self, Bucket, Delete):
        for entry in Delete["Objects"]:
            self.objects.pop(entry["Key"], None)
            self.deleted.append(entry["Key"])


class PrefixS3(FakeS3):
    """Fake S3 that reports CommonPrefixes, which carry no LastModified."""

    def list_objects_v2(self, Bucket, Prefix, Delimiter=None):
        if Delimiter:
            names = sorted(
                {
                    key[len(Prefix) :].split("/", 1)[0]
                    for key in self.objects
                    if key.startswith(Prefix)
                }
            )
            return {"CommonPrefixes": [{"Prefix": f"{Prefix}{name}/"} for name in names]}
        return super().list_objects_v2(Bucket, Prefix)


class HookTests(unittest.TestCase):
    def make_checkpoint(self, root: Path) -> Path:
        checkpoint = root / "step-00010"
        checkpoint.mkdir()
        (checkpoint / "weights.bin").write_bytes(b"synthetic-checkpoint")
        return checkpoint

    def test_disabled_without_bucket(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkpoint = self.make_checkpoint(Path(temporary))
            hook = RollingCheckpointHook(S3UploadConfig(bucket=""))
            report = asyncio.run(hook(checkpoint, step=10))
            self.assertFalse(report.enabled)
            self.assertEqual(report.uploaded, ())

    def test_uploads_files_and_writes_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkpoint = self.make_checkpoint(Path(temporary))
            client = FakeS3()
            hook = RollingCheckpointHook(
                S3UploadConfig(bucket="bucket", prefix="ckpt"),
                client_factory=lambda: client,
            )
            report = asyncio.run(hook(checkpoint, step=10))
            self.assertTrue(report.enabled)
            self.assertIn("ckpt/step-00010/weights.bin", report.uploaded)
            self.assertEqual(
                client.objects["ckpt/step-00010/weights.bin"],
                b"synthetic-checkpoint",
            )
            manifest_key = "ckpt/step-00010/manifest.json"
            self.assertEqual(report.manifest_key, manifest_key)
            manifest = json.loads(client.objects[manifest_key])
            self.assertEqual(manifest["step"], 10)
            self.assertIn("weights.bin", manifest["files"])
            self.assertEqual(len(manifest["files"]["weights.bin"]["sha256"]), 64)

    def test_missing_directory_is_reported_not_raised(self) -> None:
        hook = RollingCheckpointHook(
            S3UploadConfig(bucket="bucket"), client_factory=FakeS3
        )
        report = asyncio.run(hook("/nonexistent/checkpoint", step=1))
        self.assertTrue(report.errors)

    def test_nested_files_keep_relative_keys(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkpoint = Path(temporary) / "step-00020"
            (checkpoint / "a").mkdir(parents=True)
            (checkpoint / "b").mkdir()
            (checkpoint / "a" / "x.bin").write_bytes(b"A")
            (checkpoint / "b" / "x.bin").write_bytes(b"B")
            client = FakeS3()
            hook = RollingCheckpointHook(
                S3UploadConfig(bucket="bucket", prefix="ckpt"),
                client_factory=lambda: client,
            )
            report = asyncio.run(hook(checkpoint, step=20))
            self.assertIn("ckpt/step-00020/a/x.bin", report.uploaded)
            self.assertIn("ckpt/step-00020/b/x.bin", report.uploaded)
            self.assertEqual(client.objects["ckpt/step-00020/a/x.bin"], b"A")
            self.assertEqual(client.objects["ckpt/step-00020/b/x.bin"], b"B")

    def test_retention_keeps_current_and_newest(self) -> None:
        class TimedS3(FakeS3):
            def __init__(self):
                super().__init__()
                self.prefixes = {
                    "ckpt/step-1": "2026-12-01T00:00:00+00:00",
                    "ckpt/step-2": "2026-12-02T00:00:00+00:00",
                    "ckpt/step-3": "2026-12-03T00:00:00+00:00",
                }

            def list_objects_v2(self, Bucket, Prefix, Delimiter=None, ContinuationToken=None):
                if Delimiter:
                    return {
                        "CommonPrefixes": [
                            {"Prefix": p + "/", "LastModified": t}
                            for p, t in self.prefixes.items()
                            if p.startswith(Prefix)
                        ],
                        "IsTruncated": False,
                    }
                return super().list_objects_v2(Bucket, Prefix, Delimiter)

        with tempfile.TemporaryDirectory() as temporary:
            checkpoint = Path(temporary) / "step-3"
            checkpoint.mkdir()
            (checkpoint / "weights.bin").write_bytes(b"new")
            client = TimedS3()
            client.objects["ckpt/step-1/a"] = b"1"
            client.objects["ckpt/step-2/a"] = b"2"
            hook = RollingCheckpointHook(
                S3UploadConfig(bucket="bucket", prefix="ckpt", keep_last=2),
                client_factory=lambda: client,
            )
            report = asyncio.run(hook(checkpoint, step=3))
            self.assertEqual(report.deleted, ("ckpt/step-1/a",))
            self.assertIn("ckpt/step-2/a", client.objects)
            self.assertIn("ckpt/step-3/weights.bin", client.objects)

    def test_retention_orders_checkpoints_by_step_not_lexicographically(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            client = PrefixS3()
            hook = RollingCheckpointHook(
                S3UploadConfig(bucket="bucket", prefix="checkpoints", keep_last=2),
                client_factory=lambda: client,
            )
            for step in (9, 10, 100, 1000):
                checkpoint = root / f"step-{step}"
                checkpoint.mkdir()
                (checkpoint / "weights.bin").write_bytes(b"x")
                asyncio.run(hook(checkpoint, step=step))
            self.assertFalse(any(key.startswith("checkpoints/step-9/") for key in client.objects))
            self.assertFalse(any(key.startswith("checkpoints/step-10/") for key in client.objects))
            self.assertTrue(any(key.startswith("checkpoints/step-100/") for key in client.objects))
            self.assertTrue(any(key.startswith("checkpoints/step-1000/") for key in client.objects))

    def test_partial_upload_does_not_prune(self) -> None:
        class FlakyS3(FakeS3):
            def upload_file(self, source, bucket, key):
                if key.endswith("bad.bin"):
                    raise RuntimeError("network down")
                super().upload_file(source, bucket, key)

            def list_objects_v2(self, Bucket, Prefix, Delimiter=None):
                if Delimiter:
                    return {
                        "CommonPrefixes": [
                            {"Prefix": "ckpt/old/", "LastModified": None}
                        ]
                    }
                return super().list_objects_v2(Bucket, Prefix, Delimiter)

        with tempfile.TemporaryDirectory() as temporary:
            checkpoint = Path(temporary) / "step-00030"
            checkpoint.mkdir()
            (checkpoint / "good.bin").write_bytes(b"good")
            (checkpoint / "bad.bin").write_bytes(b"bad")
            client = FlakyS3()
            client.objects["ckpt/old/data"] = b"old"
            hook = RollingCheckpointHook(
                S3UploadConfig(bucket="bucket", prefix="ckpt", keep_last=1),
                client_factory=lambda: client,
            )
            with self.assertLogs("my_cyber.hooks", level="WARNING") as captured:
                report = asyncio.run(hook(checkpoint, step=30))
            self.assertEqual(len(captured.records), 3)
            self.assertTrue(report.errors)
            self.assertIsNone(report.manifest_key)
            self.assertEqual(report.deleted, ())
            self.assertIn("ckpt/old/data", client.objects)


if __name__ == "__main__":
    unittest.main()
