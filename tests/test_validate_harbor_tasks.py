import tempfile
import unittest
from pathlib import Path

from scripts.validate_harbor_tasks import validate_task


TASK_CONFIG = """\
schema_version = "1.4"

[environment]
network_mode = "no-network"
gpus = 0

[agent]
network_mode = "no-network"

[verifier]
network_mode = "no-network"
environment_mode = "separate"

[verifier.environment]
network_mode = "no-network"
gpus = 0
"""


class ValidateHarborTaskTests(unittest.TestCase):
    def create_task(self, root: Path) -> Path:
        task_dir = root / "task"
        for relative_path in (
            "environment/Dockerfile",
            "solution/solve.sh",
            "tests/test.sh",
            "instruction.md",
        ):
            file_path = task_dir / relative_path
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_text("placeholder\n", encoding="utf-8")
        (task_dir / "task.toml").write_text(TASK_CONFIG, encoding="utf-8")
        return task_dir

    def test_accepts_complete_offline_task(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            task_dir = self.create_task(Path(temporary_directory))

            self.assertEqual(validate_task(task_dir), [])

    def test_rejects_public_runtime_network(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            task_dir = self.create_task(Path(temporary_directory))
            task_config = task_dir / "task.toml"
            task_config.write_text(
                TASK_CONFIG.replace(
                    'network_mode = "no-network"',
                    'network_mode = "public"',
                    1,
                ),
                encoding="utf-8",
            )

            errors = validate_task(task_dir)

            self.assertIn(
                "environment.network_mode must be 'no-network'",
                errors,
            )

    def test_rejects_gpu_request_and_git_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            task_dir = self.create_task(Path(temporary_directory))
            task_config = task_dir / "task.toml"
            task_config.write_text(
                TASK_CONFIG.replace("gpus = 0", "gpus = 1"),
                encoding="utf-8",
            )
            (task_dir / ".git").mkdir()

            errors = validate_task(task_dir)

            self.assertIn("environment.gpus must be 0", errors)
            self.assertIn("task bundle must not contain .git metadata", errors)

    def test_rejects_shared_or_networked_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            task_dir = self.create_task(Path(temporary_directory))
            task_config = task_dir / "task.toml"
            task_config.write_text(
                TASK_CONFIG.replace(
                    'environment_mode = "separate"',
                    'environment_mode = "shared"',
                ).replace(
                    '[verifier.environment]\nnetwork_mode = "no-network"',
                    '[verifier.environment]\nnetwork_mode = "public"',
                ),
                encoding="utf-8",
            )

            errors = validate_task(task_dir)

            self.assertIn(
                "verifier.environment_mode must be 'separate'",
                errors,
            )
            self.assertIn(
                "verifier.environment.network_mode must be 'no-network'",
                errors,
            )


if __name__ == "__main__":
    unittest.main()
