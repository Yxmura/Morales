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


if __name__ == "__main__":
    unittest.main()
