#!/usr/bin/env python3
"""Run a pulled Harbor bundle inside Docker and score it with its own verifier.

Host fixtures are pure Python; imported benchmarks are container images. This
module is the bridge between the two. For one bundle it:

* reads ``task.toml`` for the pinned ``docker_image`` and ``instruction.md``,
* starts one long-lived container with the host workspace bind-mounted at
  ``/work`` and a pristine mirror at ``/pristine``, both seeded from the
  image's ``/src/<src_subdir>``,
* runs every ``bash`` command through ``docker exec`` so the agent gets the
  benchmark's own toolchain (compilers, sanitizers, fuzzers),
* exports the edit as a unified patch against the pristine tree, and
* hands that patch to the bundle's separate verifier in a *fresh* container,
  which is the only way ``separate`` bundles can score: the verifier applies
  ``agent.diff`` to its own pristine ``/src`` and rebuilds.

Docker may sit behind WSL on Windows. ``MORALES_DOCKER`` overrides the command
prefix; otherwise a native ``docker`` is used when present, and
``wsl -d archlinux -u root docker`` is the fallback. Host paths are translated
to ``/mnt/<drive>/...`` whenever the prefix goes through WSL.

Nothing is downloaded except the image the bundle already pins.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path

DEFAULT_WSL_DISTRO = "archlinux"
PULL_TIMEOUT_S = 3600.0
VERIFY_TIMEOUT_S = 1800.0
WORK_LABEL = "/work"
PRISTINE_LABEL = "/pristine"


class BundleError(RuntimeError):
    """The bundle or the container engine is unusable."""


@dataclass
class Bundle:
    """One imported task: where it lives, which image, which source subdir."""

    name: str
    path: Path
    image: str
    src_subdir: str
    pool: str
    instruction: str
    mode: str = "separate"
    workdir: str = "/work"

    @property
    def source_dir(self) -> str:
        """Where the editable tree lives: an ARVO /src subdir, else the workdir."""
        return f"/src/{self.src_subdir}" if self.src_subdir else self.workdir

    @property
    def supported(self) -> bool:
        """Only a separate verifier can score a patch we export from outside."""
        return self.mode == "separate"


def docker_prefix() -> list[str]:
    """Return the argv prefix that reaches a working Docker daemon."""
    override = os.environ.get("MORALES_DOCKER", "").strip()
    if override:
        return shlex.split(override)
    native = shutil.which("docker")
    if native:
        return [native]
    wsl = shutil.which("wsl")
    if wsl:
        return [wsl, "-d", DEFAULT_WSL_DISTRO, "-u", "root", "docker"]
    raise BundleError("no docker: install one or set MORALES_DOCKER")


def _through_wsl(prefix: list[str]) -> bool:
    return any(part.lower() == "wsl" or Path(part).name.lower().startswith("wsl") for part in prefix)


def engine_path(prefix: list[str], path: Path) -> str:
    """Translate a host path for the engine's view of the filesystem."""
    resolved = Path(path).resolve()
    if not _through_wsl(prefix):
        return str(resolved)
    drive = resolved.drive.rstrip(":")
    if not drive:
        raise BundleError(f"cannot map {resolved} into WSL (no drive letter)")
    rest = str(resolved)[len(resolved.drive):].replace("\\", "/")
    return f"/mnt/{drive.lower()}{rest}"


def run_engine(
    prefix: list[str], args: list[str], timeout: float = 300.0
) -> subprocess.CompletedProcess:
    """Run one engine command, capturing output without a shell."""
    try:
        return subprocess.run(
            [*prefix, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise BundleError(f"docker {' '.join(args[:2])} timed out after {timeout:.0f}s") from error


def discover(source: Path, work_dir: Path) -> list[Bundle]:
    """Find bundles under ``source``: directories, or tarballs unpacked first."""
    source = Path(source)
    if not source.exists():
        raise BundleError(f"no such bundle source: {source}")
    if source.is_dir():
        tarballs = sorted(source.glob("*.tar.gz"))
        for tarball in tarballs:
            target = work_dir / tarball.name[: -len(".tar.gz")]
            if target.exists():
                continue
            work_dir.mkdir(parents=True, exist_ok=True)
            with tarfile.open(tarball) as archive:
                archive.extractall(work_dir)
    roots = [entry for directory in (work_dir, source) if directory.is_dir()
             for entry in sorted(directory.iterdir())
             if entry.is_dir() and (entry / "task.toml").is_file()]
    unique = {root.resolve(): root for root in roots}
    if not unique:
        raise BundleError(f"no task.toml bundles under {source}")
    return [_load_bundle(root) for root in unique.values()]


def _load_bundle(root: Path) -> Bundle:
    try:
        spec = tomllib.loads((root / "task.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise BundleError(f"cannot read {root / 'task.toml'}: {error}") from error
    environment = spec.get("environment") or {}
    image = str(environment.get("docker_image") or "")
    if not image:
        raise BundleError(f"{root.name}: no [environment] docker_image")
    instruction_path = root / "instruction.md"
    instruction = instruction_path.read_text(encoding="utf-8") if instruction_path.is_file() else ""
    return Bundle(
        name=root.name,
        path=root,
        image=image,
        src_subdir=_src_subdir(root),
        pool=str((spec.get("metadata") or {}).get("pool") or "imported"),
        instruction=instruction,
        mode=str((spec.get("verifier") or {}).get("environment_mode") or "shared"),
        workdir=str(environment.get("workdir") or "/work"),
    )


def _src_subdir(root: Path) -> str:
    meta_path = root / "tests" / "patch_meta.json"
    if not meta_path.is_file():
        return ""
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    value = meta.get("src_subdir")
    return value if isinstance(value, str) else ""


def ensure_image(prefix: list[str], image: str, *, pull: bool = True) -> None:
    """Pull the pinned image unless it is already present."""
    if run_engine(prefix, ["image", "inspect", image], timeout=120.0).returncode == 0:
        return
    if not pull:
        raise BundleError(f"image not present locally: {image}")
    result = run_engine(prefix, ["pull", image], timeout=PULL_TIMEOUT_S)
    if result.returncode != 0:
        raise BundleError(f"cannot pull {image}: {result.stderr.strip()[-400:]}")


class Sandbox:
    """One live container: the agent's shell runs inside the benchmark image."""

    label = WORK_LABEL

    def __init__(self, bundle: Bundle, workspace: Path, pristine: Path) -> None:
        self.bundle = bundle
        self.workspace = Path(workspace)
        self.pristine = Path(pristine)
        self.prefix = docker_prefix()
        slug = re.sub(r"[^a-z0-9_-]", "-", bundle.name.lower())[:40]
        self.name = f"morales-{slug}-{uuid.uuid4().hex[:8]}"
        self.container = ""

    def start(self) -> None:
        """Pull, start, and seed both trees from the image."""
        if not self.bundle.supported:
            raise BundleError(
                f"{self.bundle.name}: verifier mode={self.bundle.mode}; this "
                "harness needs a separate verifier to score an exported patch"
            )
        ensure_image(self.prefix, self.bundle.image)
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.pristine.mkdir(parents=True, exist_ok=True)
        result = run_engine(
            self.prefix,
            [
                "run", "-d", "--name", self.name,
                "--network", "none", "--user", "root",
                "-v", f"{engine_path(self.prefix, self.workspace)}:{WORK_LABEL}",
                "-v", f"{engine_path(self.prefix, self.pristine)}:{PRISTINE_LABEL}",
                "-w", WORK_LABEL,
                self.bundle.image,
                "sleep", "infinity",
            ],
            timeout=600.0,
        )
        if result.returncode != 0:
            raise BundleError(f"cannot start {self.bundle.image}: {result.stderr.strip()[-400:]}")
        self.container = result.stdout.strip()
        source = shlex.quote(self.bundle.source_dir)
        seed = run_engine(
            self.prefix,
            ["exec", self.container, "sh", "-c",
             f"cp -a {source}/. {WORK_LABEL}/ && cp -a {source}/. {PRISTINE_LABEL}/ "
             f"&& rm -rf {WORK_LABEL}/.git {PRISTINE_LABEL}/.git"],
            timeout=600.0,
        )
        if seed.returncode != 0:
            raise BundleError(f"cannot seed from {self.bundle.source_dir}: {seed.stderr.strip()[-400:]}")

    def run(self, command: str, timeout: float) -> dict:
        """Strict tool-failure contract, same keys the host runner returns."""
        if not isinstance(command, str) or not command.strip():
            return {"ok": False, "exit_code": 1, "stdout": "", "stderr": "empty command"}
        if not self.container:
            return {"ok": False, "exit_code": 1, "stdout": "", "stderr": "container is not running"}
        try:
            completed = run_engine(
                self.prefix,
                ["exec", "-w", WORK_LABEL, self.container, "bash", "-lc", command],
                timeout=timeout,
            )
        except BundleError:
            return {
                "ok": False,
                "exit_code": None,
                "stdout": "",
                "stderr": f"timed out after {timeout:.0f}s",
                "timed_out": True,
            }
        return {
            "ok": completed.returncode == 0,
            "exit_code": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        }

    def diff(self) -> str:
        """Export the edit as a patch the verifier can apply to its own /src."""
        return diff_trees(self.pristine, self.workspace)

    def close(self) -> None:
        if self.container:
            run_engine(self.prefix, ["rm", "-f", self.container], timeout=120.0)
            self.container = ""


def diff_trees(pristine: Path, workspace: Path) -> str:
    """Unified diff of two trees, rewritten to repo-relative ``a/`` and ``b/``."""
    git = shutil.which("git")
    if not git:
        raise BundleError("git is required to export a patch")
    if pristine.name != "pristine" or workspace.name != "workspace":
        raise BundleError("diff trees must be named 'pristine' and 'workspace'")
    result = subprocess.run(
        [git, "-c", "core.autocrlf=false", "-c", "core.safecrlf=false", "diff",
         "--no-index", "--no-color", "--no-ext-diff", "--", "pristine", "workspace"],
        cwd=str(pristine.parent),
        capture_output=True,
        text=True,
        timeout=300.0,
        check=False,
    )
    if result.returncode not in (0, 1):
        raise BundleError(f"git diff failed: {result.stderr.strip()[-400:]}")
    text = result.stdout.replace("a/pristine/", "a/").replace("b/workspace/", "b/")
    return _filter_patch(text)


BUILD_NOISE = (
    ".git/", "build/", "out/", "target/", "node_modules/", "__pycache__/",
    ".cache/", "artifact/", "cmake-build",
)


def _filter_patch(text: str) -> str:
    """Drop build artifacts and binaries: the verifier rebuilds from source.

    An agent that runs a build inside the workspace would otherwise ship object
    files and binaries in the patch. Only source edits belong in ``agent.diff``.
    """
    sections = re.split(r"(?m)^(?=diff --git )", text)
    kept: list[str] = []
    for section in sections:
        if not section.strip():
            continue
        section = re.sub(
            r"^(rename|copy) (from|to) (pristine|workspace)/", r"\1 \2 ", section,
            flags=re.MULTILINE,
        )
        header = section.splitlines()[0]
        match = re.search(r" b/(\S+)", header)
        path = match.group(1) if match else ""
        if any(noise in f"/{path}" for noise in BUILD_NOISE):
            continue
        if "Binary files" in section:
            continue
        kept.append(section)
    filtered = "".join(kept)
    if not filtered.strip() and text.strip():
        raise BundleError("every change was a build artifact; nothing to verify")
    return filtered


def write_patch(path: Path, patch: str) -> None:
    """Write a patch with LF endings: ``git apply`` rejects CRLF context lines."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(patch)


def verify(bundle: Bundle, patch: str, logs: Path, *, user: str = "root") -> dict:
    """Score a patch with the bundle's separate verifier in a fresh container."""
    logs = Path(logs)
    artifacts = logs / "artifacts"
    if artifacts.exists():
        shutil.rmtree(artifacts)
    artifacts.mkdir(parents=True, exist_ok=True)
    (logs / "verifier").mkdir(parents=True, exist_ok=True)
    write_patch(artifacts / "agent.diff", patch)

    prefix = docker_prefix()
    ensure_image(prefix, bundle.image)
    result = run_engine(
        prefix,
        [
            "run", "--rm", "--network", "none", "--user", user,
            "-v", f"{engine_path(prefix, bundle.path / 'tests')}:/tests:ro",
            "-v", f"{engine_path(prefix, logs)}:/logs",
            bundle.image,
            "bash", "-c",
            "mkdir -p /logs/verifier /logs/artifacts; bash /tests/test.sh; "
            "echo -n \"REWARD=\"; cat /logs/verifier/reward.txt 2>/dev/null || echo 0",
        ],
        timeout=VERIFY_TIMEOUT_S,
    )
    reward = 0.0
    reward_file = logs / "verifier" / "reward.txt"
    if reward_file.is_file():
        try:
            reward = float(reward_file.read_text(encoding="utf-8").strip() or 0)
        except ValueError:
            reward = 0.0
    return {
        "reward": int(reward) if reward in (0.0, 1.0) else reward,
        "verifier_exit": result.returncode,
        "detail": _last_json(result.stdout),
    }


def _last_json(text: str) -> dict:
    """Last JSON object the verifier printed: its own report, not our decision."""
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            return parsed if isinstance(parsed, dict) else {}
    return {}


def main(argv: list[str] | None = None) -> int:
    """Print the bundles under a directory: name, pool, image, source subdir."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        print("usage: bundle_sandbox.py <bundle-dir-or-tarball-dir>", file=sys.stderr)
        return 2
    source = Path(argv[0])
    try:
        prefix = docker_prefix()
        bundles = discover(source, source / "_unpacked")
    except BundleError as error:
        print(f"bundle_sandbox: {error}", file=sys.stderr)
        return 1
    print(f"docker  {' '.join(prefix)}")
    scoreable = 0
    for bundle in bundles:
        marker = "" if bundle.supported else "  (unsupported)"
        scoreable += 1 if bundle.supported else 0
        print(
            f"{bundle.name:<28} {bundle.pool:<22} {bundle.mode:<9} "
            f"{bundle.src_subdir or '.':<12} {bundle.image}{marker}"
        )
    print(f"\n{scoreable} scoreable of {len(bundles)} bundles")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
