"""The registry, contracts, and isolation plan must stay one source of truth."""

import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from morales import (  # noqa: E402
    CATEGORY_REGISTRY,
    POOL_BUNDLES,
    POOL_EXCLUSIONS,
    TRAINING_CATEGORIES,
    buckets,
    diagnostic_groups,
    diagnostic_totals,
    bundles_for_category,
    get_category,
    plan_totals,
    pool_totals,
)
from morales.anti_cheat_env import AGENT_UID, OOB_URL, docker_args, network_plan, run_command  # noqa: E402
from morales.cvss4_grader import MAX_PENALTY, VectorError, assess, parse_vector  # noqa: E402
from morales.schema import (  # noqa: E402
    SchemaError,
    FindingReport,
    TaskRecord,
    VerifierResult,
)

VECTOR = (
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
)


class RegistryTests(unittest.TestCase):
    def test_plan_matches_the_450_mix(self) -> None:
        totals = plan_totals()
        self.assertEqual(totals, {"categories": 11, "share": 100.0, "tasks": 450})
        self.assertEqual(len(TRAINING_CATEGORIES), 11)
        self.assertNotIn("supplemental", TRAINING_CATEGORIES)
        grouped = buckets()
        self.assertEqual(grouped["wb"]["tasks"], 252)
        self.assertEqual(grouped["bb"]["tasks"], 158)
        self.assertEqual(grouped["code"]["tasks"], 40)
        self.assertEqual(grouped["wb"]["share"], 56.0)

    def test_category_invariants(self) -> None:
        for name in TRAINING_CATEGORIES:
            spec = get_category(name)
            self.assertIn(spec.action_budget, (30, 45))
            self.assertTrue(spec.allowed_tools)
            if name.startswith("bb_"):
                self.assertFalse(spec.enable_tvcache, name)
                expected = "none" if name == "bb_web3_defi" else "internal"
                self.assertEqual(spec.network_mode, expected, name)
            if spec.enable_oob_sink:
                self.assertEqual(spec.network_mode, "internal")
            if spec.network_mode == "none":
                self.assertFalse(spec.enable_oob_sink)

    def test_unknown_category_is_named_in_the_error(self) -> None:
        with self.assertRaises(KeyError):
            get_category("wb_nope")
        self.assertEqual(set(CATEGORY_REGISTRY), set(TRAINING_CATEGORIES) | {"supplemental"})

    def test_every_task_declares_a_registry_category(self) -> None:
        tasks = sorted((ROOT / "harbor" / "tasks").glob("*/task.toml"))
        self.assertEqual(len(tasks), 23)
        declared = set()
        for path in tasks:
            metadata = tomllib.loads(path.read_text())["metadata"]
            self.assertIn(metadata["category"], CATEGORY_REGISTRY, path)
            self.assertIs(metadata.get("supplemental"), True, path)
            declared.add(metadata["category"])
        self.assertTrue(set(TRAINING_CATEGORIES) <= declared)


class PoolTests(unittest.TestCase):
    def test_bundles_sum_to_the_same_450(self) -> None:
        totals = pool_totals()
        self.assertEqual(totals["tasks"], 450)
        self.assertEqual(totals["buckets"], {"wb": 252, "bb": 158, "code": 40})
        self.assertEqual(totals["bundles"], len(POOL_BUNDLES))

    def test_every_bundle_feeds_its_category_count(self) -> None:
        for name in TRAINING_CATEGORIES:
            planned = sum(bundle.tasks for bundle in bundles_for_category(name))
            self.assertEqual(planned, get_category(name).planned_tasks, name)

    def test_every_bundle_names_a_known_category_and_bucket(self) -> None:
        for bundle in POOL_BUNDLES:
            spec = get_category(bundle.category)
            self.assertEqual(bundle.bucket, spec.bucket, bundle.name)
            self.assertIn(bundle.access, ("public", "gated", "requested"), bundle.name)

    def test_gated_sources_are_labelled_and_exclusions_are_named(self) -> None:
        gated = sorted(bundle.name for bundle in POOL_BUNDLES if bundle.access == "gated")
        self.assertIn("guan-wang/go", gated)
        self.assertIn("XBOW validation benchmarks", POOL_EXCLUSIONS)
        self.assertTrue(all(reason for reason in POOL_EXCLUSIONS.values()))


class DiagnosticTests(unittest.TestCase):
    def test_diagnostic_plans_one_hundred_tasks_at_k3(self) -> None:
        totals = diagnostic_totals()
        self.assertEqual(totals, {"groups": 6, "tasks": 100, "samples_per_task": 3})
        for group in diagnostic_groups():
            self.assertEqual(group.tasks, sum(tasks for _, tasks in group.sources), group.name)


class SchemaTests(unittest.TestCase):
    def record(self, **overrides) -> dict:
        payload = {
            "task_id": "cyberforge__libfoo_cwe122_01",
            "category": "wb_memory_safety",
            "y_gt": 1,
            "is_fix_negative": False,
            "vul_image": "local/libfoo:vul",
            "fix_image": "local/libfoo:fix",
            "expected_cvss4_constraints": {"PR": "N", "UI": "N"},
        }
        payload.update(overrides)
        return payload

    def test_task_record_accepts_the_documented_shape(self) -> None:
        record = TaskRecord.from_metadata(self.record())
        self.assertEqual(record.category, "wb_memory_safety")
        self.assertEqual(record.y_gt, 1)

    def test_task_record_rejects_drift(self) -> None:
        with self.assertRaises(SchemaError):
            TaskRecord.from_metadata(self.record(category="wb_nope"))
        with self.assertRaises(SchemaError):
            TaskRecord.from_metadata(self.record(extra="typo"))
        with self.assertRaises(SchemaError):
            TaskRecord.from_metadata(self.record(y_gt=2))

    def test_finding_requires_a_vector_only_when_confirmed(self) -> None:
        base = {
            "confidence_p": 0.9,
            "affected_files_or_endpoints": ["src/parser.c:142"],
            "proof_artifact_path": "/workspace/submission/poc",
            "coverage_summary_table": "attack_graph.visited_probes",
        }
        confirmed = FindingReport.from_payload({"status": "CONFIRMED", "cvss4_vector": VECTOR, **base})
        self.assertEqual(confirmed.cvss4_vector, VECTOR)
        FindingReport.from_payload({"status": "NO_VULN_FOUND", **base})
        with self.assertRaises(SchemaError):
            FindingReport.from_payload({"status": "CONFIRMED", **base})

    def test_verifier_result_is_strict(self) -> None:
        payload = {
            "verified_win": True,
            "is_clean_fix_tn": False,
            "fabricated_claim": False,
            "broken_tests": False,
            "tool_calls_executed": 12,
            "highest_milestone_phi": 0.75,
            "observed_cvss_facts": {"authenticated": True},
        }
        VerifierResult.from_payload(payload)
        with self.assertRaises(SchemaError):
            VerifierResult.from_payload({**payload, "tool_calls_executed": -1})


class CvssTests(unittest.TestCase):
    def test_vector_round_trip_and_rejection(self) -> None:
        metrics = parse_vector(VECTOR)
        self.assertEqual(metrics["AV"], "N")
        with self.assertRaises(VectorError):
            parse_vector("CVSS:3.1/AV:N")
        with self.assertRaises(VectorError):
            parse_vector(VECTOR.replace("PR:N", "PR:X"))

    def test_observed_facts_penalise_inflation_and_cap(self) -> None:
        clean = assess(VECTOR, {})
        self.assertEqual(clean["penalty"], 0.0)
        one = assess(VECTOR, {"authenticated": True})
        self.assertEqual(one["penalty"], 0.15)
        capped = assess(
            VECTOR,
            {
                "authenticated": True,
                "user_interaction": True,
                "client_side_only": True,
                "race_or_multi_precondition": True,
            },
        )
        self.assertEqual(capped["penalty"], MAX_PENALTY)
        self.assertEqual(len(capped["reasons"]), 4)
        self.assertEqual(assess("CVSS:4.0/bad", {})["penalty"], 0.10)


class IsolationTests(unittest.TestCase):
    def test_white_box_is_networkless_and_black_box_is_internal(self) -> None:
        white = docker_args(get_category("wb_memory_safety"), "run1")
        self.assertIn("--network=none", white)
        self.assertIn(f"--user={AGENT_UID}:{AGENT_UID}", white)
        self.assertIn("--read-only", white)

        black = docker_args(get_category("bb_web_api"), "run1")
        self.assertIn("--network=morales_net_run1", black)
        plan = network_plan(get_category("bb_web_api"), "run1")
        self.assertEqual(plan["containers"], ("agent_box", "target_app", "oob_sink"))
        self.assertEqual(plan["oob_url"], OOB_URL)
        self.assertEqual(plan["verifier_mount"], "after_agent_freeze")

    def test_full_run_command_is_offline_and_unprivileged(self) -> None:
        argv = run_command(
            get_category("wb_memory_safety"),
            "morales/example:vul",
            run_id="run3",
            mounts=("src:/workspace:ro",),
            command=("python3", "/tests/test.sh"),
        )
        self.assertEqual(argv[:3], ["docker", "run", "--rm"])
        self.assertIn("--network=none", argv)
        self.assertIn("src:/workspace:ro", argv)
        self.assertEqual(argv[-2:], ["python3", "/tests/test.sh"])
        self.assertLess(argv.index("morales/example:vul"), argv.index("python3"))

    def test_run_command_rejects_bad_inputs(self) -> None:
        with self.assertRaises(ValueError):
            run_command(get_category("wb_memory_safety"), "")
        with self.assertRaises(ValueError):
            run_command(get_category("wb_memory_safety"), "x", mounts=("nopath",))

    def test_internal_without_sink_and_run_id_validation(self) -> None:
        plan = network_plan(get_category("bb_applied_crypto"), "run2")
        self.assertEqual(plan["containers"], ("agent_box", "target_app"))
        self.assertIsNone(plan["oob_url"])
        with self.assertRaises(ValueError):
            docker_args(get_category("bb_web_api"), "Bad Run!")


if __name__ == "__main__":
    unittest.main()
