"""Static launch guard that encodes the launch trap list.

The guard reads the colocate launch command (from argv or from a launch script
without executing it) and rejects the exact flag combinations that the design
marks as traps: TP greater than one, CPU optimizer offload, missing session
server v2, missing disk-offload flags, wrapper flags, and so on. It also
checks the required invariants (sequence length, batch sizes, checkpoint
retention, dotted hook paths) and the environment contract (TMPDIR on scratch,
SGLang DSMEM/FP4 switches).

The guard is static: it starts no process, opens no socket, and reads only the
files named on the command line. Failures return a non-zero exit status so CI
can enforce the contract.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

__all__ = [
    "GuardReport",
    "REQUIRED_FLAGS",
    "FORBIDDEN_FLAGS",
    "HOOK_FLAGS",
    "REPO_HOOK_PREFIXES",
    "check_argv",
    "check_script",
    "check_text",
    "check_k8s",
    "check_hook_modules",
    "hook_module_path",
]

# Required single-value flags: flag -> allowed values (None means "any value").
REQUIRED_FLAGS: dict[str, tuple[str, ...] | None] = {
    "--colocate": None,
    "--use-session-server": ("v2",),
    "--use-dynamic-global-batch-size": None,
    "--use-dynamic-batch-size": None,
    "--session-server-port": ("30000",),
    "--sglang-router-port": ("31000",),
    "--max-seq-len": ("24576",),
    "--seq-length": ("24576",),
    "--rollout-max-response-len": ("8192",),
    "--rollout-batch-size": ("16",),
    "--over-sampling-batch-size": ("20",),
    "--num-rollout": ("60", "80"),
    "--n-samples-per-prompt": ("8",),
    "--num-steps-per-rollout": ("1",),
    "--keep-checkpoint-every": ("10000",),
    "--keep-recent-checkpoints": ("1",),
    # Weights-only checkpoints are expensive; the plan uses 10 and the guard
    # accepts tighter values for flaky spot windows.
    "--save-interval": ("1", "2", "5", "10"),
    "--no-save-optim": None,
    "--no-load-optim": None,
    "--stream-optimizer-state-to-disk": None,
    "--offload-train": None,
    "--offload-train-target": ("disk",),
    "--te-precision-config-file": None,
    "--custom-megatron-post-save-hook-path": (
        "trainer.hooks.async_upload_to_s3",
        "rl.hooks.async_upload_to_s3",
    ),
    "--custom-agent-function-path": ("trainer.harbor_agent.run",),
    "--rollout-function-path": ("trainer.rollout.SDPOHarborRolloutFn",),
    "--custom-reward-post-process-path": ("trainer.rewards.pprs_brier_post_process",),
    # The three Harbor rollout hooks: generation, dynamic sampling, and the
    # per-sample reward. All three live in the public tree, so a missing module
    # is a launch error rather than a private-side detail.
    "--custom-generate-function-path": ("common.harbor_abort.generate",),
    "--dynamic-sampling-filter-path": ("common.harbor_rollout.check_no_infra_failure",),
    "--custom-rm-path": ("common.harbor_rollout.reward_func",),
    "--rm-url": None,
    "--custom-tis-function-path": None,
    "--tensor-model-parallel-size": ("1",),
    "--pipeline-model-parallel-size": ("1",),
    "--expert-model-parallel-size": ("8",),
    "--expert-tensor-parallel-size": ("1",),
    "--sglang-tp-size": ("8",),
    "--sglang-dp-size": ("1",),
    "--sglang-ep-size": ("8",),
    "--sglang-moe-runner-backend": ("flashinfer_mxfp4",),
    "--tis-lower-bound": ("0.5",),
    "--tis-upper-bound": ("2.0",),
    "--micro-batch-size": ("1",),
    "--max-tokens-per-gpu": ("8192",),
    "--model-name": ("deepseekv4",),
    "--dsv4-impl": ("megatron",),
    "--use-tis": None,
    "--use-rs": None,
    "--use-opd": None,
    "--loss-type": ("custom_loss",),
    "--custom-loss-function-path": ("rl.loss.up_echo_loss",),
    "--custom-convert-samples-to-train-data-path": ("rl.data.convert_with_echo_masks",),
    "--grad-reduce-in-bf16": None,
    "--eps-clip": ("0.2",),
    "--advantage-estimator": ("grpo",),
}

# Flags that must never appear in a colocate launch (launch traps).
FORBIDDEN_FLAGS = (
    ("--optimizer-cpu-offload", "trap 3: use disk streaming, not CPU optimizer offload"),
    (
        "--stream-optimizer-state-page-cache-mb",
        "trap 4: leave the page-cache limit unset (None)",
    ),
    ("--sequence-parallel", "trap 5: sequence parallelism is incompatible with dsv4 megatron"),
    (
        "--accumulate-allreduce-grads-in-fp32",
        "trap 5: forbidden with --dsv4-impl megatron",
    ),
    ("--use-rollout-indexer-replay", "trap 11: forbidden under megatron"),
    (
        "--sglang-enable-dp-attention",
        "trap 14: forbidden during 8-GPU RL",
    ),
)

# Flags that carry a dotted module path. Values with a repository-owned prefix
# must resolve to a file under one of the launch import roots, so a renamed or
# deleted hook fails the guard instead of failing after the GPUs are allocated.
HOOK_FLAGS = (
    "--custom-agent-function-path",
    "--custom-convert-samples-to-train-data-path",
    "--custom-generate-function-path",
    "--custom-loss-function-path",
    "--custom-reward-post-process-path",
    "--dynamic-sampling-filter-path",
    "--rollout-function-path",
)

REPO_HOOK_PREFIXES = (
    "common.",
    "harbor_security.",
    "morales.",
    "pi_harness.",
    "rl.",
    "trainer.",
)

# Required environment variables and their neutral expected values.
REQUIRED_ENV = {
    "SGLANG_DSV4_FP4_EXPERTS": "1",
    "MILES_SGLANG_DUMMY_LOAD": "1",
    "SGLANG_DISABLE_MULTIMEM_AG": "1",
    "SGLANG_SKIP_CHECKPOINT_LOAD_CHECK": "1",
    "HARBOR_MAX_SEQ_LEN": "24576",
}

_WARN_ENV = {"MALLOC_ARENA_MAX": "2", "SGLANG_OPT_FP8_WO_A_GEMM": "0"}

_SECRET_PATTERNS = (
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_ASSIGNMENT = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_DOLLAR_BRACE = "$" + "{"


@dataclass(frozen=True)
class GuardReport:
    """Result of a static launch-guard check."""

    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    checks: int = 0
    label: str = "launch"

    @property
    def ok(self) -> bool:
        return not self.errors

    def as_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "ok": self.ok,
            "checks": self.checks,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }

    def to_json(self) -> str:
        return json.dumps(self.as_dict(), indent=2, sort_keys=True)


def _unquote(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _resolve(raw: str, env: Mapping[str, str], depth: int = 0) -> str:
    """Resolve a shell-style variable reference using a static environment."""
    if depth > 8:
        return raw
    value = _unquote(raw)
    if value.startswith(_DOLLAR_BRACE) and value.endswith("}"):
        inner = value[2:-1]
        if ":-" in inner:
            _name, default = inner.split(":-", 1)
            return _resolve(default, env, depth + 1)
        name = inner.split(":", 1)[0]
        return _resolve(env.get(name, ""), env, depth + 1) if env.get(name) else ""
    if value.startswith("$") and len(value) > 1:
        name = value[1:]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and env.get(name):
            return _resolve(env[name], env, depth + 1)
    return value


def _parse_assignments(text: str) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in text.splitlines():
        match = _ASSIGNMENT.match(line.strip())
        if match:
            env[match.group(1)] = match.group(2).strip()
    return env


def _extract_cmd_block(text: str) -> str:
    start = text.find("CMD=(")
    if start < 0:
        return ""
    body_start = start + len("CMD=(")
    match = re.search(r"^\)\s*$", text[body_start:], flags=re.MULTILINE)
    if match is None:
        return ""
    return text[body_start : body_start + match.start()]


def _tokens_from_script(text: str) -> list[str]:
    body = _extract_cmd_block(text)
    if not body:
        return []
    try:
        return shlex.split(body, comments=False, posix=True)
    except ValueError:
        return body.split()


def parse_flags(
    tokens: Sequence[str], env: Mapping[str, str] | None = None
) -> dict[str, list[str | None]]:
    """Parse long flags into a mapping of flag -> list of values.

    A bare flag stores None; a flag with a value stores the value, resolved
    through the supplied static environment. Repeated flags keep every value in
    order; callers use the last one.
    """
    environment = env or {}
    flags: dict[str, list[str | None]] = {}
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.startswith("--") and len(token) > 2:
            if "=" in token:
                name, value = token.split("=", 1)
                flags.setdefault(name, []).append(_resolve(value, environment))
            else:
                name = token
                value: str | None = None
                if index + 1 < len(tokens) and not tokens[index + 1].startswith("--"):
                    value = _resolve(tokens[index + 1], environment)
                    index += 1
                flags.setdefault(name, []).append(value)
        index += 1
    return flags


def _last(flags: Mapping[str, list[str | None]], name: str) -> str | None:
    values = flags.get(name)
    if not values:
        return None
    return values[-1]


def hook_module_path(module: str, roots: Sequence[str | Path]) -> Path | None:
    """Resolve a dotted hook path to the module file that must provide it.

    A hook path is ``package.module.attribute``, so the longest prefix that
    resolves to a file wins: ``rl.data.convert_with_echo_masks`` resolves
    through ``rl/data.py``.
    """
    parts = module.split(".")
    if not all(parts):
        return None
    for length in range(len(parts), 0, -1):
        for root in roots:
            base = Path(root).joinpath(*parts[:length])
            for candidate in (base.with_suffix(".py"), base / "__init__.py"):
                if candidate.is_file():
                    return candidate
    return None


def check_hook_modules(
    flags: Mapping[str, list[str | None]],
    roots: Sequence[str | Path],
) -> tuple[list[str], int]:
    """Check that repository-owned hook modules exist under ``roots``.

    Upstream hooks (for example ``examples.*`` from the Miles checkout) are
    skipped: this guard can only see the tree it ships with.

    Returns:
        ``(errors, checks)`` where ``errors`` names every unresolvable hook and
        ``checks`` counts the repository-owned hooks that were examined.
    """
    errors: list[str] = []
    checks = 0
    for flag in HOOK_FLAGS:
        for value in flags.get(flag, ()):
            if not value or not value.startswith(REPO_HOOK_PREFIXES):
                continue
            checks += 1
            if hook_module_path(value, roots) is None:
                searched = ", ".join(str(root) for root in roots)
                errors.append(f"{flag} = {value!r} does not resolve under {searched}")
    return errors, checks


def _is_loopback_url(value: str) -> bool:
    """True when ``value`` is a loopback HTTP URL."""
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https"):
        return False
    host = parsed.hostname or ""
    if host in ("localhost", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _flag_checks(
    flags: Mapping[str, list[str | None]],
    env: Mapping[str, str],
    *,
    label: str,
    text: str | None = None,
    script_mode: bool = False,
) -> GuardReport:
    errors: list[str] = []
    warnings: list[str] = []
    checks = 0

    for name, allowed in REQUIRED_FLAGS.items():
        checks += 1
        if name not in flags:
            errors.append(f"missing required flag {name}")
            continue
        if allowed is None:
            continue
        value = _last(flags, name)
        if value not in allowed:
            errors.append(
                f"{name} must be one of {sorted(allowed)}, got {value!r} (trap list)"
            )

    for name, reason in FORBIDDEN_FLAGS:
        checks += 1
        if name in flags:
            errors.append(f"forbidden flag {name}: {reason}")

    checks += 1
    if _last(flags, "--colocate-memory-peak-device") == "gpu":
        errors.append(
            "forbidden --colocate-memory-peak-device gpu: trap 6 (B300 memory peak)"
        )

    checks += 1
    if "--group-rm" in flags and "--eval-interval" in flags:
        errors.append("trap 11: --group-rm must not be combined with --eval-interval")

    checks += 1
    if "--use-session-server" in flags and _last(flags, "--use-session-server") is None:
        errors.append("trap 13: bare --use-session-server is forbidden; pass v2")

    checks += 1
    try:
        tp = int(_last(flags, "--tensor-model-parallel-size") or 1)
    except ValueError:
        tp = 1
        errors.append("--tensor-model-parallel-size must be an integer")
    if tp > 1:
        errors.append("trap 5: tensor-model-parallel-size must be 1 on B300")

    for name, expected in REQUIRED_ENV.items():
        checks += 1
        actual = env.get(name)
        if actual is None:
            errors.append(f"missing required environment variable {name}")
        elif expected is not None and _resolve(actual, env) != expected:
            errors.append(
                f"{name} must be {expected!r}, got {_resolve(actual, env)!r}"
            )

    for name, expected in _WARN_ENV.items():
        checks += 1
        if name in env and _resolve(env[name], env) != expected:
            warnings.append(f"{name} is {_resolve(env[name], env)!r}, expected {expected!r}")

    checks += 1
    tmpdir = _resolve(env.get("TMPDIR", ""), env) if env.get("TMPDIR") else ""
    if not tmpdir:
        errors.append("TMPDIR must be set to a /scratch path (trap 22)")
    elif not tmpdir.startswith("/scratch"):
        warnings.append(f"TMPDIR is {tmpdir!r}; RAID-0 scratch is /scratch/tmp")

    checks += 1
    offload_dir = _last(flags, "--offload-train-disk-dir") or ""
    if offload_dir and not offload_dir.startswith("/scratch"):
        warnings.append(
            f"--offload-train-disk-dir is {offload_dir!r}; expected a /scratch path"
        )

    checks += 1
    rm_url = _last(flags, "--rm-url") or ""
    if rm_url and not _is_loopback_url(rm_url):
        errors.append(
            f"--rm-url is {rm_url!r}; the reward endpoint must stay on loopback"
        )

    if script_mode and text is not None:
        checks += 2
        if "set -f" not in text:
            errors.append("trap 8: launch script must use set -f around model args")
        if "read -ra DSV4_MODEL_ARGS" not in text:
            errors.append("trap 8: launch script must build DSV4_MODEL_ARGS with read -ra")

    if text is not None:
        text_report = check_text(text, label=label)
        errors.extend(text_report.errors)
        warnings.extend(text_report.warnings)

    return GuardReport(
        errors=tuple(errors),
        warnings=tuple(warnings),
        checks=checks,
        label=label,
    )


def check_argv(
    argv: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    label: str = "argv",
) -> GuardReport:
    """Check a resolved launch argument vector."""
    flags = parse_flags(argv, env or {})
    return _flag_checks(flags, env or {}, label=label)


def check_script(
    path: str | Path,
    *,
    env: Mapping[str, str] | None = None,
) -> GuardReport:
    """Check a launch script without executing it.

    The CMD=( ... ) block is parsed statically, and shell variable assignments
    in the script are resolved so parameterised flags are checked with their
    default values.
    """
    source = Path(path).expanduser()
    text = source.read_text(encoding="utf-8")
    resolved_env = _parse_assignments(text)
    if env:
        resolved_env.update(env)
    tokens = _tokens_from_script(text)
    if not tokens:
        return GuardReport(
            errors=(f"no CMD=( ... ) block found in {source}",),
            label=str(source),
        )
    flags = parse_flags(tokens, resolved_env)
    report = _flag_checks(
        flags,
        resolved_env,
        label=str(source),
        text=text,
        script_mode=True,
    )
    # The script sits in `rl/configs/`, so the two import roots it exports are
    # its parent (`trainer.*`, `common.*`) and the repository root (`rl.*`).
    hook_errors, hook_checks = check_hook_modules(
        flags, (source.parent.parent, source.parent.parent.parent)
    )
    if hook_checks:
        report = GuardReport(
            errors=report.errors + tuple(hook_errors),
            warnings=report.warnings,
            checks=report.checks + hook_checks,
            label=report.label,
        )
    return report


def check_text(text: str, *, label: str = "text") -> GuardReport:
    """Reject credential-shaped strings and non-placeholder IPv4 addresses."""
    errors: list[str] = []
    warnings: list[str] = []
    checks = 0
    for pattern in _SECRET_PATTERNS:
        checks += 1
        if pattern.search(text):
            errors.append(f"credential-shaped string matched {pattern.pattern!r}")
    for match in _IPV4.finditer(text):
        checks += 1
        address = match.group(0)
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        if parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified:
            continue
        errors.append(
            f"non-placeholder IP address {address} in {label}; use a <PLACEHOLDER>"
        )
    if "0.0.0.0" in text:
        warnings.append("0.0.0.0 appears in the text; confirm it is a bind guard, not a target")
    return GuardReport(errors=tuple(errors), warnings=tuple(warnings), checks=checks, label=label)


def _k8s_documents(text: str) -> list[Any]:
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        return []
    try:
        return [doc for doc in yaml.safe_load_all(text) if isinstance(doc, dict)]
    except yaml.YAMLError:
        return []


def _walk(value: Any) -> Iterable[tuple[str, Any]]:
    if isinstance(value, Mapping):
        for key, child in value.items():
            yield str(key), child
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


def check_k8s(path: str | Path) -> GuardReport:
    """Check the sanitized Kubernetes skeleton against placement/isolation rules."""
    source = Path(path).expanduser()
    text = source.read_text(encoding="utf-8")
    errors: list[str] = []
    warnings: list[str] = []
    checks = 0

    text_report = check_text(text, label=str(source))
    errors.extend(text_report.errors)
    warnings.extend(text_report.warnings)
    checks += text_report.checks

    def require(condition: bool, message: str) -> None:
        nonlocal checks
        checks += 1
        if not condition:
            errors.append(message)

    require("uk-south1" in text, "cluster must be pinned to uk-south1")
    require("7.50" in text, "spot bid cap of 7.50 USD/GPU-hr must be present")
    require("/scratch" in text, "local NVMe RAID-0 mount must be /scratch")
    require("169.254" in text, "link-local metadata range must be blocked")
    require("oob.internal:8888" in text, "OOB callback receiver must be declared")
    require("hostNetwork: true" not in text, "hostNetwork must never be enabled")
    require("privileged: true" not in text, "privileged containers are forbidden")
    require(
        "compute.instance.gpu.b300" in text,
        "the B300 quota ID must be documented (defaults to 0)",
    )
    require(
        "--template-spot-pricing-policy-id" in text,
        "preemptible nodes must reference a billing pricing policy",
    )
    require(
        "--template-local-disks-config-kubelet-ephemeral" in text,
        "local SSD must be exposed through the node-group template",
    )
    require(
        "kind: SpotPricingPolicy" not in text,
        "pricing policies and node groups are not Kubernetes CRDs",
    )

    documents = _k8s_documents(text)
    if documents:
        kinds = {doc.get("kind") for doc in documents}
        for kind in ("Namespace", "ServiceAccount", "ConfigMap", "NetworkPolicy"):
            require(kind in kinds, f"missing Kubernetes object: {kind}")
        for key, value in _walk(documents):
            upper = key.upper()
            if any(token in upper for token in ("TOKEN", "API_KEY", "PASSWORD", "SECRET_KEY")):
                if isinstance(value, str) and "<" not in value:
                    errors.append(f"possible secret in Kubernetes field {key}")
    else:
        warnings.append("PyYAML unavailable; structural Kubernetes checks skipped")

    return GuardReport(
        errors=tuple(errors), warnings=tuple(warnings), checks=checks, label=str(source)
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Static launch and placement guard.")
    parser.add_argument("--script", type=Path, help="launch script to check")
    parser.add_argument(
        "--argv",
        nargs=argparse.REMAINDER,
        help="resolved launch argv (use -- to separate)",
    )
    parser.add_argument("--k8s", type=Path, help="Kubernetes skeleton to check")
    parser.add_argument("--all", action="store_true", help="check the bundled configs")
    parser.add_argument("--json", action="store_true", help="emit JSON reports")
    args = parser.parse_args(argv)

    repo = Path(__file__).resolve().parents[1]
    targets: list[GuardReport] = []
    if args.all:
        args.script = repo / "configs" / "miles_dsv4_colocate.sh"
        args.k8s = repo / "configs" / "nebius_uk_south1_k8s.yaml"
    if args.script:
        targets.append(check_script(args.script))
    if args.argv:
        values = list(args.argv)
        if values and values[0] == "--":
            values = values[1:]
        targets.append(check_argv(values, label="argv"))
    if args.k8s:
        targets.append(check_k8s(args.k8s))
    if not targets:
        parser.error("choose --script, --argv, --k8s, or --all")

    if args.json:
        print(json.dumps([report.as_dict() for report in targets], indent=2, sort_keys=True))
    else:
        for report in targets:
            status = "PASS" if report.ok else "FAIL"
            print(f"[{status}] {report.label} ({report.checks} checks)")
            for error in report.errors:
                print(f"  error: {error}")
            for warning in report.warnings:
                print(f"  warning: {warning}")
    return 0 if all(report.ok for report in targets) else 1


if __name__ == "__main__":
    raise SystemExit(main())
