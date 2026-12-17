"""Docker bundle bridge: discovery, path mapping, patch export, patch filtering."""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "morales_bundle_sandbox", ROOT / "scripts" / "bundle_sandbox.py"
)
assert SPEC and SPEC.loader
bundles = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = bundles
SPEC.loader.exec_module(bundles)

TASK_TOML = """
schema_version = "1.4"

[task]
name = "demo/bundle"

[metadata]
pool = "defensive_repo_patch"

[environment]
docker_image = "example/img:1@sha256:abc"

[verifier]
environment_mode = "separate"
"""


def make_bundle(root: Path, *, image: str | None = "example/img:1@sha256:abc", subdir: str = "jsoncpp") -> Path:
    (root / "tests").mkdir(parents=True)
    (root / "instruction.md").write_text("Fix /workspace please\n", encoding="utf-8")
    toml = TASK_TOML if image is not None else TASK_TOML.replace(
        'docker_image = "example/img:1@sha256:abc"', ""
    )
    (root / "task.toml").write_text(toml, encoding="utf-8")
    (root / "tests" / "patch_meta.json").write_text(json.dumps({"src_subdir": subdir}), encoding="utf-8")
    return root


class DiscoveryTests(unittest.TestCase):
    def test_image_pool_and_source_subdir_are_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            make_bundle(Path(tmp) / "demo")
            found = bundles.discover(Path(tmp), Path(tmp) / "unpacked")
        self.assertEqual(len(found), 1)
        bundle = found[0]
        self.assertEqual(bundle.name, "demo")
        self.assertEqual(bundle.pool, "defensive_repo_patch")
        self.assertEqual(bundle.src_subdir, "jsoncpp")
        self.assertEqual(bundle.mode, "separate")
        self.assertTrue(bundle.supported)
        self.assertEqual(bundle.source_dir, "/src/jsoncpp")
        self.assertIn("/workspace", bundle.instruction)

    def test_missing_source_is_an_error(self) -> None:
        with self.assertRaises(bundles.BundleError):
            bundles.discover(Path("no-such-bundle-dir"), Path("no-such-bundle-dir") / "unpacked")

    def test_bundle_without_image_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            make_bundle(Path(tmp) / "demo", image=None)
            with self.assertRaises(bundles.BundleError):
                bundles.discover(Path(tmp), Path(tmp) / "unpacked")

    def test_shared_verifier_is_not_scoreable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_bundle(Path(tmp) / "demo")
            shared = TASK_TOML.split("[verifier]")[0]
            (root / "task.toml").write_text(shared, encoding="utf-8")
            found = bundles.discover(Path(tmp), Path(tmp) / "unpacked")
        self.assertEqual(found[0].mode, "shared")
        self.assertFalse(found[0].supported)

    def test_missing_patch_meta_falls_back_to_the_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = make_bundle(Path(tmp) / "demo", subdir="")
            (root / "tests" / "patch_meta.json").unlink()
            lines = [
                line + ('\nworkdir = "/testbed"' if line.startswith("docker_image") else "")
                for line in TASK_TOML.splitlines()
            ]
            (root / "task.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")
            found = bundles.discover(Path(tmp), Path(tmp) / "unpacked")
        self.assertEqual(found[0].source_dir, "/testbed")
        self.assertTrue(found[0].supported)


class PrefixTests(unittest.TestCase):
    def test_override_wins(self) -> None:
        previous = os.environ.get("MORALES_DOCKER")
        os.environ["MORALES_DOCKER"] = "wsl -d other -u root docker"
        try:
            self.assertEqual(
                bundles.docker_prefix(), ["wsl", "-d", "other", "-u", "root", "docker"]
            )
        finally:
            if previous is None:
                os.environ.pop("MORALES_DOCKER", None)
            else:
                os.environ["MORALES_DOCKER"] = previous

    def test_native_prefix_keeps_the_host_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(bundles.engine_path(["docker"], Path(tmp)), str(Path(tmp).resolve()))

    @unittest.skipUnless(os.name == "nt", "drive mapping only exists on Windows")
    def test_wsl_prefix_maps_the_drive(self) -> None:
        mapped = bundles.engine_path(["wsl", "-d", "archlinux", "docker"], Path("C:/tmp/x"))
        self.assertEqual(mapped, "/mnt/c/tmp/x")


class DiffTests(unittest.TestCase):
    def _trees(self, tmp: Path) -> tuple[Path, Path]:
        pristine = tmp / "pristine"
        workspace = tmp / "workspace"
        (pristine / "src").mkdir(parents=True)
        (workspace / "src").mkdir(parents=True)
        (pristine / "src" / "a.c").write_text("int x = 1;\n", encoding="utf-8")
        (workspace / "src" / "a.c").write_text("int x = 2;\n", encoding="utf-8")
        return pristine, workspace

    def test_paths_are_repo_relative(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pristine, workspace = self._trees(Path(tmp))
            patch = bundles.diff_trees(pristine, workspace)
        self.assertIn("diff --git a/src/a.c b/src/a.c", patch)
        self.assertIn("--- a/src/a.c", patch)
        self.assertIn("+++ b/src/a.c", patch)
        self.assertNotIn("pristine/", patch)
        self.assertNotIn("workspace/", patch)

    def test_other_names_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            left = Path(tmp) / "before"
            right = Path(tmp) / "after"
            left.mkdir()
            right.mkdir()
            with self.assertRaises(bundles.BundleError):
                bundles.diff_trees(left, right)

    def test_identical_trees_produce_no_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pristine = Path(tmp) / "pristine"
            workspace = Path(tmp) / "workspace"
            for tree in (pristine, workspace):
                tree.mkdir()
                (tree / "a.txt").write_text("same\n", encoding="utf-8")
            self.assertEqual(bundles.diff_trees(pristine, workspace), "")


class PatchFilterTests(unittest.TestCase):
    SOURCE = (
        "diff --git a/src/a.c b/src/a.c\n"
        "index 111..222 100644\n"
        "--- a/src/a.c\n"
        "+++ b/src/a.c\n"
        "@@ -1 +1 @@\n"
        "-int x = 1;\n"
        "+int x = 2;\n"
    )
    OBJECT = (
        "diff --git a/build/a.o b/build/a.o\n"
        "index 333..444 100644\n"
        "Binary files a/build/a.o and b/build/a.o differ\n"
    )

    def test_build_artifacts_are_dropped(self) -> None:
        filtered = bundles._filter_patch(self.OBJECT + self.SOURCE)
        self.assertIn("src/a.c", filtered)
        self.assertNotIn("build/a.o", filtered)

    def test_noise_only_patch_is_an_error(self) -> None:
        with self.assertRaises(bundles.BundleError):
            bundles._filter_patch(self.OBJECT)

    def test_patch_is_written_with_lf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "agent.diff"
            bundles.write_patch(target, self.SOURCE)
            raw = target.read_bytes()
        self.assertNotIn(b"\r", raw)
        self.assertTrue(raw.endswith(b"\n"))


class SandboxContractTests(unittest.TestCase):
    def _sandbox(self, tmp: Path) -> bundles.Sandbox:
        bundle = bundles.Bundle(
            name="demo",
            path=Path(tmp),
            image="example/img:1",
            src_subdir="",
            pool="demo",
            instruction="",
        )
        return bundles.Sandbox(bundle, Path(tmp) / "workspace", Path(tmp) / "pristine")

    def test_empty_command_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload = self._sandbox(Path(tmp)).run("   ", 5)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["stderr"], "empty command")

    def test_missing_container_reports_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload = self._sandbox(Path(tmp)).run("ls", 5)
        self.assertFalse(payload["ok"])
        self.assertIn("not running", payload["stderr"])

    def test_container_name_is_namespaced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = self._sandbox(Path(tmp))
        self.assertTrue(sandbox.name.startswith("morales-demo-"))


if __name__ == "__main__":
    unittest.main()
