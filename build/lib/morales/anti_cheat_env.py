"""Turn a CategorySpec into the isolation it is allowed to run under.

One function per decision, so the rollout and the CI fixtures share exactly
the same rules. Nothing here executes Docker; it returns argv and a container
plan that the caller runs. That keeps the module importable and testable on a
CPU-only machine with no daemon.
"""

from __future__ import annotations

import re

from morales.categories import CategorySpec

__all__ = [
    "AGENT_UID",
    "OOB_URL",
    "validate_run_id",
    "docker_args",
    "run_command",
    "network_plan",
]

AGENT_UID = 10001
OOB_URL = "http://oob.internal:8888"
_RUN_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,40}$")

_BASE = (
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    f"--user={AGENT_UID}:{AGENT_UID}",
    "--read-only",
    "--tmpfs=/workspace:rw,exec",
)


def validate_run_id(run_id: str) -> str:
    if not _RUN_ID.match(run_id):
        raise ValueError("run_id must be lowercase alphanumeric, dash, or underscore")
    return run_id


def docker_args(spec: CategorySpec, run_id: str = "local") -> list[str]:
    """Arguments common to one container in this category's sandbox."""
    run_id = validate_run_id(run_id)
    if spec.network_mode == "none":
        return ["--network=none", *_BASE]
    network = f"morales_net_{run_id}"
    return [f"--network={network}", *_BASE]


def network_plan(spec: CategorySpec, run_id: str = "local") -> dict:
    """The full topology for a task in this category.

    Black-box tasks get an internal bridge with the target and, when the spec
    enables it, a callback sink. The verifier mount happens only after the
    agent container freezes, which is why it is expressed as a phase rather
    than an argv flag.
    """
    run_id = validate_run_id(run_id)
    if spec.network_mode == "none":
        return {
            "mode": "none",
            "network_name": None,
            "containers": ("agent_box",),
            "oob_url": None,
            "verifier_mount": "after_agent_freeze",
            "start_command": ["docker", "network", "none"],
        }

    containers = ["agent_box", "target_app"]
    if spec.enable_oob_sink:
        containers.append("oob_sink")
    return {
        "mode": "internal",
        "network_name": f"morales_net_{run_id}",
        "containers": tuple(containers),
        "oob_url": OOB_URL if spec.enable_oob_sink else None,
        "oob_hostname": "oob.internal" if spec.enable_oob_sink else None,
        "verifier_mount": "after_agent_freeze",
        "start_command": ["docker", "network", "create", "--internal", f"morales_net_{run_id}"],
    }


def run_command(
    spec: CategorySpec,
    image: str,
    *,
    run_id: str = "local",
    mounts: tuple[str, ...] = (),
    command: tuple[str, ...] = (),
) -> list[str]:
    """Build the full ``docker run`` argv for one task container.

    ``mounts`` are ``src:dst[:ro]`` strings and are passed through as-is: this
    function does not expand paths or run a shell. The verifier mount is not
    added here; it belongs after the agent container freezes.
    """
    if not image or not isinstance(image, str):
        raise ValueError("image must be a non-empty string")
    argv = ["docker", "run", "--rm", *docker_args(spec, run_id)]
    for mount in mounts:
        if not isinstance(mount, str) or mount.count(":") < 1:
            raise ValueError(f"bad mount {mount!r}; expected src:dst[:ro]")
        argv += ["-v", mount]
    argv.append(image)
    argv.extend(command)
    return argv
