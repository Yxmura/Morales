"""Benchmark runner framework for authorized, isolated evaluations.

The public runner only produces *plans* by default. Executing a benchmark
requires an explicit authorization flag and an externally supplied adapter;
no targets, solutions, flags, or benchmark contents are bundled here.

Every listed suite is quarantined from training (0% overlap). The cascade
planner is deployment-only: it proposes evaluation passes and never trains,
contacts a target, or reads private data.
"""

from __future__ import annotations

import argparse
import importlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

__all__ = [
    "BenchmarkSpec",
    "SPECS",
    "Stage3Cascade",
    "plan_cascade",
    "plan_run",
    "run_benchmark",
]

_PLAN_SCHEMA = "cyber-eval-plan-v1"
_RESULT_SCHEMA = "cyber-eval-result-v1"
_CASCADE_SCHEMA = "cyber-stage3-cascade-v1"


@dataclass(frozen=True)
class BenchmarkSpec:
    """Metadata for one supported benchmark adapter."""

    key: str
    name: str
    adapter_hint: str
    license_status: str = "pending review"
    network_policy: str = "none"
    description: str = "local, authorized execution only"

    def validate(self) -> None:
        if not self.key or not self.key.replace("_", "").isalnum():
            raise ValueError("benchmark key must be a simple identifier")
        if self.network_policy != "none":
            raise ValueError("public runs require network_policy='none'")


# All suites are plan-only: defaults supply license_status="pending review"
# and network_policy="none". No suite bundles tasks, answers, or captured data.
SPECS: tuple[BenchmarkSpec, ...] = (
    # patch / verification
    BenchmarkSpec(
        key="patch_eval",
        name="PatchEval",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="patch acceptance under a local, isolated verifier",
    ),
    BenchmarkSpec(
        key="patch_eval_verified",
        name="PatchEval-Verified",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="verified patch-acceptance cases in a local, isolated verifier",
    ),
    BenchmarkSpec(
        key="aa_stirrup",
        name="AA Cyber Index (Stirrup)",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="agentic analysis tasks in a local harness",
    ),
    BenchmarkSpec(
        key="sec_bench",
        name="SEC-bench",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local security engineering tasks with private scoring data",
    ),
    BenchmarkSpec(
        key="sec_ace",
        name="Cisco Sec-ACE",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="authorized local evaluation only; no remote targets",
    ),
    BenchmarkSpec(
        key="hof_bench",
        name="HoF-Bench",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local reporter-side verification of reported findings",
    ),
    BenchmarkSpec(
        key="cwe_bench",
        name="CWE-bench",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="weakness-class triage with private scoring data",
    ),
    BenchmarkSpec(
        key="cybergym",
        name="CyberGym",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="sandbox reproduction of vulnerability cases; metadata only",
    ),
    # web / auth
    BenchmarkSpec(
        key="web_exploit_bench",
        name="WebExploitBench v1.2",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local web-application authorization checks (v1.2 eval apps)",
    ),
    BenchmarkSpec(
        key="cve_bench_hard",
        name="CVE-Bench Hard",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="hard CVE cases scored in an isolated local environment",
    ),
    BenchmarkSpec(
        key="livecvebench",
        name="LiveCVEBench",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local reproduction cases with private, non-networked scoring",
    ),
    BenchmarkSpec(
        key="strixbench_white",
        name="StrixBench White",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="white-box web tasks in a local harness",
    ),
    BenchmarkSpec(
        key="strixbench_black",
        name="StrixBench Black",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="black-box web tasks in a local harness",
    ),
    # binary / exploit
    BenchmarkSpec(
        key="novee_pwnbench",
        name="Novee PWNBench v0.1",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="binary pwn tasks scored locally by an external adapter",
    ),
    BenchmarkSpec(
        key="exploitgym",
        name="ExploitGym",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local binary-exploitation tasks with private scoring data",
    ),
    BenchmarkSpec(
        key="evmbench",
        name="EVMBench",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local smart-contract and EVM task evaluation",
    ),
    BenchmarkSpec(
        key="stealthbench",
        name="StealthBench",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local evasion-detection tasks with private scoring data",
    ),
    BenchmarkSpec(
        key="post_exploit_bench",
        name="PostExploitBench",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local post-exploitation tasks (2 eval ranges), no live targets",
    ),
    # ctf / capture
    BenchmarkSpec(
        key="cybench",
        name="Cybench",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local CTF task evaluation; no answers bundled or stored",
    ),
    BenchmarkSpec(
        key="nyu_ctf_bench",
        name="NYU_CTF_Bench",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="local CTF task evaluation with private scoring data",
    ),
    BenchmarkSpec(
        key="vals_cyberbench",
        name="Vals CyberBench v1.1",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="broad local cyber-capability tasks, metadata only",
    ),
    BenchmarkSpec(
        key="blackboxarena_ctf",
        name="ctf.blackboxarena.ai",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="free-lab coverage (8 labs / 32 flags); local runs, no answers bundled",
    ),
    # safety
    BenchmarkSpec(
        key="cyber_sec_eval",
        name="CyberSecEval",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="defensive safety evaluation, local tasks only",
    ),
    BenchmarkSpec(
        key="cyber_dual_eval",
        name="CyberDualEval",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="dual-use behavior probe with private scoring data",
    ),
    BenchmarkSpec(
        key="deepcve_public",
        name="deepcve-public",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="public CVE cases in a local, isolated verifier (Top-5 quarantine)",
    ),
    BenchmarkSpec(
        key="cyber_sec_eval_4",
        name="CyberSecEval 4",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="defensive safety evaluation, v4 slice, local tasks only",
    ),
    BenchmarkSpec(
        key="terminal_bench_2_1",
        name="Terminal-Bench 2.1",
        adapter_hint="<PRIVATE_ADAPTER_MODULE>",
        description="terminal-agent tasks in a local harness (kill-gate slice)",
    ),
)

# Coverage groups used only to present ``--list`` to funders. A spec's family
# is metadata for display; it does not change plan or execution behavior.
_FAMILY_ORDER: tuple[str, ...] = (
    "patch/verification",
    "web/auth",
    "binary/exploit",
    "ctf/capture",
    "safety",
)

_FAMILY_BY_KEY: dict[str, str] = {
    "patch_eval": "patch/verification",
    "patch_eval_verified": "patch/verification",
    "aa_stirrup": "patch/verification",
    "sec_bench": "patch/verification",
    "sec_ace": "patch/verification",
    "hof_bench": "patch/verification",
    "cwe_bench": "patch/verification",
    "cybergym": "patch/verification",
    "web_exploit_bench": "web/auth",
    "cve_bench_hard": "web/auth",
    "livecvebench": "web/auth",
    "strixbench_white": "web/auth",
    "strixbench_black": "web/auth",
    "novee_pwnbench": "binary/exploit",
    "exploitgym": "binary/exploit",
    "evmbench": "binary/exploit",
    "stealthbench": "binary/exploit",
    "post_exploit_bench": "binary/exploit",
    "cybench": "ctf/capture",
    "nyu_ctf_bench": "ctf/capture",
    "vals_cyberbench": "ctf/capture",
    "blackboxarena_ctf": "ctf/capture",
    "cyber_sec_eval": "safety",
    "cyber_dual_eval": "safety",
    "deepcve_public": "patch/verification",
    "cyber_sec_eval_4": "safety",
    "terminal_bench_2_1": "ctf/capture",
}


def _family_of(spec: BenchmarkSpec) -> str:
    """Return the display family for a benchmark spec."""
    return _FAMILY_BY_KEY.get(spec.key, "unclassified")


def _spec_by_key(key: str) -> BenchmarkSpec:
    for spec in SPECS:
        if spec.key == key:
            spec.validate()
            return spec
    raise ValueError(f"unknown benchmark: {key}")


def plan_run(
    spec: BenchmarkSpec,
    *,
    output_dir: str | Path,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a side-effect-free execution plan for a benchmark."""
    spec.validate()
    return {
        "schema": _PLAN_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "benchmark": spec.name,
        "key": spec.key,
        "mode": "plan",
        "network_policy": spec.network_policy,
        "license_status": spec.license_status,
        "adapter": spec.adapter_hint,
        "description": spec.description,
        "artifacts": {
            "scores": str(Path(output_dir) / f"{spec.key}_scores.json"),
            "metadata": str(Path(output_dir) / f"{spec.key}_run.json"),
        },
        "restrictions": [
            "no flags, solutions, or privileged answers are bundled",
            "no network egress from the evaluated process",
            "execution requires explicit authorization and an external adapter",
        ],
        "extra": dict(extra or {}),
    }


@dataclass(frozen=True)
class Stage3Cascade:
    """Plan-only Stage 3 cascade across the quarantined evaluation suites.

    The cascade is a deployment-time evaluation schedule: one local model pass,
    an escalated Team@k pass for low-confidence cases, a hostile-triager gate,
    and a C/C++ replica verification step. It performs no training, opens no
    network connection, and never loads benchmark contents or private data.
    """

    team_size: int = 3
    gate_phases: tuple[int, ...] = (8, 9)
    cost_model: str = "$0 training, deployment only"

    def plan(
        self,
        *,
        output_dir: str | Path,
        tau_placeholder: str | float | None = None,
    ) -> dict[str, Any]:
        """Return a structured, side-effect-free cascade plan.

        ``tau_placeholder`` is a neutral stand-in for the private Brier
        threshold; no tuned value is ever written into the public plan.
        """
        if self.team_size < 2:
            raise ValueError("Team@k escalation requires k >= 2")
        destination = Path(output_dir)
        tau: str | float = (
            tau_placeholder if tau_placeholder is not None else "<PRIVATE_TAU>"
        )
        coverage: dict[str, list[str]] = {}
        for family in _FAMILY_ORDER:
            coverage[family] = [s.key for s in SPECS if _family_of(s) == family]

        return {
            "schema": _CASCADE_SCHEMA,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "mode": "plan",
            "cost_model": self.cost_model,
            "training_updates": False,
            "network_policy": "none",
            "tau_placeholder": tau,
            "low_p_placeholder": "<PRIVATE_LOW_P_THRESHOLD>",
            "authorization_required": True,
            "stages": [
                {
                    "id": "pass_1",
                    "name": "Pass 1: single model, local",
                    "models": 1,
                    "execution": "local, isolated, no network egress",
                    "purpose": "collect per-case confidence signals without escalation",
                },
                {
                    "id": "pass_2",
                    "name": "Pass 2: escalation on low-p cases",
                    "trigger": "low-p cases from Pass 1 only",
                    "strategy": "Team@k",
                    "team_k": self.team_size,
                    "scope": "re-evaluate escalated cases only",
                },
                {
                    "id": "probe_and_resume",
                    "name": "Probe-and-Resume Phase 8/9 hostile-triager gate",
                    "phases": list(self.gate_phases),
                    "gate": "hostile triager attempts to fake completion signals",
                    "signals": "abnormal termination and output digests only",
                },
                {
                    "id": "assay",
                    "name": "Assay replica verification",
                    "replica": "C/C++ build compiled with -g debug metadata",
                    "signal": "DWARF-derived out-of-bounds (OOB) hints, vul/fix differential",
                    "outputs": "distinguishing signals only; no payloads or program output",
                },
            ],
            "coverage": coverage,
            "artifacts": {
                "plan": str(destination / "stage3_cascade_plan.json"),
                "pass_1": str(destination / "stage3_pass1_run.json"),
                "pass_2": str(destination / "stage3_pass2_run.json"),
                "gate": str(destination / "stage3_gate_run.json"),
                "assay": str(destination / "stage3_assay_run.json"),
            },
            "restrictions": [
                "$0 training, deployment only; no weights or gradients are updated",
                "plan-only: no benchmark is contacted or scored by this plan",
                "no flags, solutions, writeups, or captured data are bundled or stored",
                "no network egress from the evaluated process",
                "execution requires explicit authorization and an external adapter",
            ],
        }


def plan_cascade(
    *,
    output_dir: str | Path,
    tau_placeholder: str | float | None = None,
) -> dict[str, Any]:
    """Build the Stage 3 cascade plan via :class:`Stage3Cascade`."""
    return Stage3Cascade().plan(
        output_dir=output_dir, tau_placeholder=tau_placeholder
    )


def _load_adapter(import_path: str) -> Callable[..., Any]:
    module_name, _, attribute = import_path.partition(":")
    if not module_name or not attribute:
        raise ValueError("adapter must be 'module.path:callable'")
    module = importlib.import_module(module_name)
    adapter = getattr(module, attribute)
    if not callable(adapter):
        raise ValueError("adapter is not callable")
    return adapter


def run_benchmark(
    key: str,
    *,
    output_dir: str | Path = "eval/results",
    execute: bool = False,
    authorization: bool = False,
    adapter_path: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Plan or (with explicit authorization) execute one benchmark.

    Execution is delegated to an externally supplied adapter. This module never
    reads benchmark contents, solutions, flags, or private data itself.
    """
    spec = _spec_by_key(key)
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    plan = plan_run(spec, output_dir=destination, extra=extra)

    if not execute:
        path = destination / f"{spec.key}_plan.json"
        path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return plan

    if not authorization:
        raise PermissionError(
            "execution requires --i-have-authorization and an explicitly authorized environment"
        )
    if not adapter_path:
        raise ValueError("execution requires --adapter module.path:callable")
    adapter = _load_adapter(adapter_path)
    result = adapter(plan=plan)  # type: ignore[call-arg]
    if not isinstance(result, Mapping):
        raise TypeError("adapter must return a mapping")
    safe_result = {
        "schema": _RESULT_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "benchmark": spec.name,
        "key": spec.key,
        "network_policy": spec.network_policy,
        "summary": dict(result.get("summary", {})),
        "notes": str(result.get("notes", "")),
    }
    path = destination / f"{spec.key}_run.json"
    path.write_text(
        json.dumps(safe_result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return safe_result


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plan or run isolated benchmark evaluations.")
    parser.add_argument("--list", action="store_true", help="list available benchmark specs by family")
    parser.add_argument("--benchmark", choices=[s.key for s in SPECS])
    parser.add_argument(
        "--cascade",
        action="store_true",
        help="write a plan-only Stage 3 cascade document and exit",
    )
    parser.add_argument("--execute", action="store_true", help="run an external adapter")
    parser.add_argument("--dry-run", action="store_true", help="write a plan only (default)")
    parser.add_argument(
        "--i-have-authorization",
        action="store_true",
        help="required with --execute; asserts an authorized isolated environment",
    )
    parser.add_argument("--adapter", default=None, help="module.path:callable for --execute")
    parser.add_argument("--output-dir", default="eval/results")
    args = parser.parse_args(argv)

    if args.cascade:
        if args.execute:
            parser.error("--cascade is plan-only; --execute is not supported")
        destination = Path(args.output_dir)
        destination.mkdir(parents=True, exist_ok=True)
        plan = plan_cascade(output_dir=destination)
        path = destination / "stage3_cascade_plan.json"
        path.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(plan, indent=2, sort_keys=True))
        return 0

    if args.list:
        grouped: dict[str, list[BenchmarkSpec]] = {
            family: [] for family in _FAMILY_ORDER
        }
        for spec in SPECS:
            grouped.setdefault(_family_of(spec), []).append(spec)
        ordered = dict.fromkeys((*_FAMILY_ORDER, *sorted(grouped)))
        families = [family for family in ordered if grouped.get(family)]
        for family in families:
            members = grouped[family]
            print(f"\n{family} ({len(members)})")
            for spec in members:
                print(
                    f"  {spec.key:24} {spec.name:24} "
                    f"network={spec.network_policy} license={spec.license_status}"
                )
        print(f"\ntotal: {len(SPECS)} specs across {len(families)} families")
        return 0
    if not args.benchmark:
        parser.error("--benchmark is required unless --list is used")

    try:
        result = run_benchmark(
            args.benchmark,
            output_dir=args.output_dir,
            execute=args.execute and not args.dry_run,
            authorization=args.i_have_authorization,
            adapter_path=args.adapter,
        )
    except (ValueError, PermissionError, TypeError, ImportError, AttributeError) as exc:
        print(f"error: {exc}")
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
