"""Config generation and launch-guard contracts."""

import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parent))

from configs.dsv4_te_bf16_indexer import IndexerConfig, config_from_mapping
from harbor_security.launch_guard import (
    check_argv,
    check_hook_modules,
    check_k8s,
    check_script,
    check_text,
)


class IndexerConfigTests(unittest.TestCase):
    def test_inline_yaml_is_json_and_neutral(self) -> None:
        payload = json.loads(IndexerConfig().to_yaml_inline())
        self.assertEqual(payload["dtype"], "bfloat16")
        self.assertTrue(payload["offline"])
        self.assertFalse(payload["allow_network"])

    def test_te_precision_keeps_indexer_projection_in_bf16(self) -> None:
        payload = json.loads(IndexerConfig().to_te_precision_yaml())
        scope = payload["te_precision_config"]
        self.assertIn("*.self_attention.indexer.linear_weights_proj", scope)
        self.assertEqual(
            scope["*.self_attention.indexer.linear_weights_proj"]["dtype"],
            "bfloat16",
        )

    def test_rejects_unknown_keys_and_network(self) -> None:
        with self.assertRaises(ValueError):
            config_from_mapping({"unknown": 1})
        with self.assertRaises(ValueError):
            IndexerConfig(allow_network=True).validate()

    def test_lsh_bands_cannot_exceed_permutations(self) -> None:
        with self.assertRaises(ValueError):
            IndexerConfig(lsh_bands=128, minhash_perms=64).validate()


class LaunchGuardTests(unittest.TestCase):
    def test_bundled_launch_script_passes(self) -> None:
        report = check_script(ROOT / "configs" / "miles_dsv4_colocate.sh")
        self.assertTrue(report.ok, report.errors)
        self.assertGreaterEqual(report.checks, 50)

    def test_bundled_launch_hooks_resolve_on_disk(self) -> None:
        # Every repository-owned hook path must name a module the script can
        # actually import; the guard counts them with the flag checks.
        report = check_script(ROOT / "configs" / "miles_dsv4_colocate.sh")
        self.assertTrue(report.ok, report.errors)
        self.assertGreaterEqual(report.checks, 80)

    def test_repository_hooks_import_and_expose_callables(self) -> None:
        import importlib

        text = " ".join(
            (ROOT / "configs" / "miles_dsv4_colocate.sh")
            .read_text(encoding="utf-8")
            .split()
        )
        expected = {
            "--custom-generate-function-path": ("common.harbor_abort", "generate"),
            "--custom-agent-function-path": ("trainer.harbor_agent", "run"),
            "--rollout-function-path": ("trainer.rollout", "SDPOHarborRolloutFn"),
            "--dynamic-sampling-filter-path": (
                "common.harbor_rollout",
                "check_no_infra_failure",
            ),
            "--custom-rm-path": ("common.harbor_rollout", "reward_func"),
            "--custom-loss-function-path": ("rl.loss", "up_echo_loss"),
            "--custom-convert-samples-to-train-data-path": (
                "rl.data",
                "convert_with_echo_masks",
            ),
            "--custom-reward-post-process-path": (
                "trainer.rewards",
                "pprs_brier_post_process",
            ),
            "--custom-megatron-post-save-hook-path": ("trainer.hooks", "async_upload_to_s3"),
        }
        for flag, (module, attribute) in expected.items():
            self.assertIn(f"{flag} {module}.{attribute}", text, flag)
            self.assertTrue(
                callable(getattr(importlib.import_module(module), attribute)), flag
            )

    def test_missing_hook_module_is_reported(self) -> None:
        errors, checks = check_hook_modules(
            {"--custom-loss-function-path": ["rl.absent.up_echo_loss"]},
            (ROOT, ROOT.parent),
        )
        self.assertEqual(checks, 1)
        self.assertTrue(errors)
        self.assertIn("does not resolve", errors[0])

    def test_upstream_hook_paths_are_not_resolved_locally(self) -> None:
        errors, checks = check_hook_modules(
            {"--custom-tis-function-path": ["examples.infra_features.mis.compute_mis"]},
            (ROOT, ROOT.parent),
        )
        self.assertEqual(checks, 0)
        self.assertEqual(errors, [])

    def test_reward_endpoint_must_stay_on_loopback(self) -> None:
        report = check_argv(["--colocate", "--rm-url", "http://198.51.100.7:31000/generate"])
        self.assertFalse(report.ok)
        self.assertTrue(any("loopback" in error for error in report.errors))

    def test_dry_run_resolves_the_contract_flags(self) -> None:
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is unavailable")
        proc = subprocess.run(
            [bash, "configs/miles_dsv4_colocate.sh"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env={**os.environ, "DRY_RUN": "1"},
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for expected in (
            "--use-session-server  v2",
            "--use-opd",
            "--te-precision-config-file",
            "--offload-train-target  disk",
            "--custom-agent-function-path  trainer.harbor_agent.run",
            "--loss-type  custom_loss",
            "--custom-loss-function-path  rl.loss.up_echo_loss",
            "--custom-convert-samples-to-train-data-path  rl.data.convert_with_echo_masks",
            "--grad-reduce-in-bf16",
        ):
            self.assertIn(expected, proc.stdout)

    def test_custom_loss_flags_are_required_by_guard(self) -> None:
        report = check_argv(["--colocate", "--use-session-server", "v2"])
        joined = " ".join(report.errors)
        self.assertIn("custom-loss-function-path", joined)
        self.assertIn("custom-convert-samples-to-train-data-path", joined)

    def test_rejects_trap_flag_combinations(self) -> None:
        report = check_argv(
            [
                "--colocate",
                "--tensor-model-parallel-size",
                "2",
                "--optimizer-cpu-offload",
            ]
        )
        self.assertFalse(report.ok)
        joined = " ".join(report.errors)
        self.assertIn("tensor-model-parallel-size", joined)
        self.assertIn("optimizer-cpu-offload", joined)

    def test_bare_session_server_is_rejected(self) -> None:
        report = check_argv(["--colocate", "--use-session-server"])
        self.assertFalse(report.ok)
        self.assertTrue(any("session-server" in error for error in report.errors))

    def test_group_rm_with_eval_interval_is_rejected(self) -> None:
        report = check_argv(
            ["--colocate", "--group-rm", "--eval-interval", "50"]
        )
        self.assertFalse(report.ok)
        self.assertTrue(any("group-rm" in error for error in report.errors))

    def test_k8s_skeleton_passes(self) -> None:
        report = check_k8s(ROOT / "configs" / "nebius_uk_south1_k8s.yaml")
        self.assertTrue(report.ok, report.errors)

    def test_bootstrap_uses_verified_nebius_cli(self) -> None:
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is unavailable")
        proc = subprocess.run(
            [bash, "configs/nebius_bootstrap.sh"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        output = proc.stdout + proc.stderr
        for expected in (
            "compute.instance.gpu.b300",
            "--pricing-max-price-v1-max-price",
            "--template-preemptible",
            "--template-spot-pricing-policy-id",
            "--template-local-disks-config-kubelet-ephemeral",
            "8gpu-192vcpu-2768gb",
            "--template-on-demand",
            "kubectl",
        ):
            self.assertIn(expected, output)

    def test_text_guard_blocks_secrets_and_public_ips(self) -> None:
        self.assertFalse(check_text("hf_" + "a" * 32).ok)
        self.assertFalse(check_text("http://203.0.113.10/").ok)
        self.assertTrue(check_text("http://127.0.0.1:8080/").ok)
        self.assertTrue(check_text("http://169.254.169.254/").ok)


if __name__ == "__main__":
    unittest.main()
