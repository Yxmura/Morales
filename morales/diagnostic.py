"""The 100-task pre-RL diagnostic: what is measured before any training.

A `k=3` screening of one hundred tasks on the student predicts how much RL will
lift it (`R² = 0.91` in the design note). The composition is public; the task
content is not, and no run is implied until one exists.

The plan is checked on import: the six groups sum to 100, every group's sources
sum to the group's count, and `k` is three.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "DIAGNOSTIC_K",
    "DIAGNOSTIC_TOTAL",
    "DiagnosticGroup",
    "diagnostic_groups",
    "diagnostic_totals",
]

DIAGNOSTIC_TOTAL = 100
DIAGNOSTIC_K = 3


@dataclass(frozen=True)
class DiagnosticGroup:
    """One band of the diagnostic and the sources it draws from."""

    name: str
    sources: tuple[tuple[str, int], ...]

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("diagnostic group needs a name")
        if not self.sources:
            raise ValueError(f"{self.name}: no sources")
        names = [name for name, _ in self.sources]
        if len(set(names)) != len(names):
            raise ValueError(f"{self.name}: duplicate source")
        for name, tasks in self.sources:
            if not name.strip():
                raise ValueError(f"{self.name}: empty source name")
            if tasks <= 0:
                raise ValueError(f"{self.name}/{name}: tasks must be positive")

    @property
    def tasks(self) -> int:
        """Tasks in this group, summed from its sources."""
        return sum(tasks for _, tasks in self.sources)

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "tasks": self.tasks,
            "sources": [
                {"name": name, "tasks": tasks} for name, tasks in self.sources
            ],
        }


_GROUPS = (
    DiagnosticGroup(
        "white_box_vul_fix",
        (
            ("AmL-hug/cyberforge-projects", 10),
            ("guan-wang/php", 10),
        ),
    ),
    DiagnosticGroup(
        "multi_lang_repo_patch",
        (
            ("harness-hub/UltraCyber", 10),
            ("livecvebench/CVE-Factory", 10),
        ),
    ),
    DiagnosticGroup(
        "auth_policy",
        (
            ("tencent/VulnGym", 8),
            ("harness-hub/UltraCyber (authorization)", 7),
        ),
    ),
    DiagnosticGroup(
        "live_web",
        (
            ("ctf.blackboxarena.ai (held out)", 8),
            ("AgentCyberRange/WebExploitBench (train)", 7),
            ("SSRF / cve-bench", 5),
            ("daxtar2/ATOBench", 5),
        ),
    ),
    DiagnosticGroup(
        "supply_chain",
        (
            ("VEX-Bench-style dependency checks", 5),
            ("cider-security-research/cicd-goat", 5),
        ),
    ),
    DiagnosticGroup(
        "web3_chaining",
        (
            ("theredguild/damn-vulnerable-defi v4", 5),
            ("CTF-Dojo Tier 4", 5),
        ),
    ),
)

DIAGNOSTIC_GROUPS: tuple[DiagnosticGroup, ...] = _GROUPS


def diagnostic_groups() -> tuple[DiagnosticGroup, ...]:
    """The ordered diagnostic groups."""
    return DIAGNOSTIC_GROUPS


def diagnostic_totals() -> dict:
    """Totals for the diagnostic plan, computed from the groups."""
    return {
        "groups": len(DIAGNOSTIC_GROUPS),
        "tasks": sum(group.tasks for group in DIAGNOSTIC_GROUPS),
        "samples_per_task": DIAGNOSTIC_K,
    }


def _check_plan() -> None:
    names = [group.name for group in DIAGNOSTIC_GROUPS]
    if len(set(names)) != len(names):
        raise ValueError("duplicate diagnostic group")
    totals = diagnostic_totals()
    if totals["tasks"] != DIAGNOSTIC_TOTAL:
        raise ValueError(
            f"diagnostic must plan {DIAGNOSTIC_TOTAL} tasks, got {totals['tasks']}"
        )
    if DIAGNOSTIC_K != 3:
        raise ValueError("the screening filter is k=3")


_check_plan()
