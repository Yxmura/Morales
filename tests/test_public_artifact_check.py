import unittest

from scripts.check_public_artifacts import private_artifact_reason


class PublicArtifactCheckTests(unittest.TestCase):
    def test_blocks_private_model_and_training_artifacts(self) -> None:
        blocked_paths = (
            "models/release.safetensors",
            "checkpoints/step-10.distcp",
            "training_data/train_450.jsonl",
            "eval_holdout.jsonl",
            "traces/run.trajectory.jsonl",
            ".env.local",
            "keys/deploy.pem",
        )

        for path in blocked_paths:
            with self.subTest(path=path):
                self.assertIsNotNone(private_artifact_reason(path))

    def test_allows_source_docs_and_example_environment_file(self) -> None:
        allowed_paths = (
            "scripts/check_public_artifacts.py",
            "docs/public-release-policy.md",
            ".env.example",
            "eval/results/summary.csv",
        )

        for path in allowed_paths:
            with self.subTest(path=path):
                self.assertIsNone(private_artifact_reason(path))


if __name__ == "__main__":
    unittest.main()
