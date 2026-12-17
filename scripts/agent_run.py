#!/usr/bin/env python3
"""Drive every host-runnable Harbor fixture through an OpenAI-compatible endpoint.

One endpoint, one key, one command:

    export DEEPINFRA_API_KEY=...
    python3 scripts/agent_run.py                # every fixture
    python3 scripts/agent_run.py --list         # what would run
    python3 scripts/agent_run.py --only authz-idor,web-ssrf-fetch

Per task the runner copies only the agent-visible files into a temporary
workspace, proves the fixture still scores 0 before any edit, runs a bounded
``bash`` + ``submit`` tool loop against the model, scores the result with the
fixture's own oracle, and writes a transcript.

Nothing leaves the machine except the model requests. The API key is read from
the environment (or a flag), never written to disk, never passed to the sandbox,
and redacted from every transcript line. Runs land in ``runs/<UTC stamp>/``,
which is gitignored: the transcripts are traces and stay private.

Scoring is the same code ``make fixtures`` uses, so a passing run here means the
same thing a passing gate means there.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / "harbor" / "tasks"
DEFAULT_BASE_URL = "https://api.deepinfra.com/v1/openai"
DEFAULT_MODEL = "deepseek-ai/DeepSeek-V4-Flash-0731"
DEFAULT_API_KEY_ENV = ("DEEPINFRA_API_KEY", "OPENAI_API_KEY")
MAX_TOOL_CHARS = 6000
SKIP_ENV = (
    "DEEPINFRA_API_KEY",
    "OPENAI_API_KEY",
    "HF_TOKEN",
    "WANDB_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
)

Transport = Callable[[list[dict[str, Any]], list[dict[str, Any]]], dict[str, Any]]


class RunnerError(RuntimeError):
    """Raised for configuration or transport problems, never for a bad patch."""


class CostCapExceeded(RunnerError):
    """Raised when the spend cap would be crossed: stop, do not overspend."""


def _load_fixture_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "morales_check_fixtures", ROOT / "scripts" / "check_fixtures.py"
    )
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise RunnerError("could not load check_fixtures.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@dataclass(frozen=True)
class Task:
    """One fixture, reduced to what the agent may see."""

    name: str
    path: Path
    kind: str
    instruction: str
    category: str
    image: str = ""
    src_subdir: str = ""

    @property
    def visible_dir(self) -> Path:
        return self.path / "environment"

    @property
    def instruction_path(self) -> Path:
        return self.path / "instruction.md"


@dataclass
class RunConfig:
    base_url: str
    model: str
    api_key: str
    out_dir: Path
    max_turns: int = 20
    command_timeout: float = 90.0
    request_timeout: float = 300.0
    temperature: float = 0.2
    price_in: float = 0.06
    price_cached: float = 0.015
    price_out: float = 0.18
    keep: bool = False
    verify_baseline: bool = True
    k: int = 1
    profile: str = "fixtures"
    max_cost: float | None = None
    max_context: int | None = None
    actions_whitebox: int = 30
    actions_blackbox: int = 40
    spent_usd: float = 0.0

    def actions_for(self, category: str) -> int:
        """Action budget: 30 on white-box work, 40 on black-box, per the plan."""
        if self.profile != "baseline":
            return self.max_turns
        white_box = category.startswith("wb_") or any(
            word in category for word in ("patch", "audit", "repair")
        )
        return self.actions_whitebox if white_box else self.actions_blackbox

    def redact(self, text: str) -> str:
        if self.api_key and self.api_key in text:
            return text.replace(self.api_key, "<REDACTED_API_KEY>")
        return text


def discover_tasks(root: Path = TASKS) -> list[Task]:
    """Return the fixtures whose oracle can score a host-side workspace."""
    kinds = {
        "matrix": "cases.json",
        "http": "scenario.json",
        "answer": "expected.json",
    }
    tasks: list[Task] = []
    for path in sorted(p for p in root.iterdir() if p.is_dir()):
        kind = next(
            (name for name, marker in kinds.items() if (path / "tests" / marker).is_file()),
            None,
        )
        if kind is None or not (path / "instruction.md").is_file():
            continue
        tasks.append(
            Task(
                name=path.name,
                path=path,
                kind=kind,
                instruction=(path / "instruction.md").read_text(encoding="utf-8"),
                category=_category_of(path),
            )
        )
    return tasks


def _bundle_module() -> Any:
    """Import the Docker bridge lazily: host-only runs never probe Docker."""
    scripts = str(ROOT / "scripts")
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    import bundle_sandbox  # noqa: PLC0415

    return bundle_sandbox


def _bundle_of(task: Task) -> Any:
    return _bundle_module().Bundle(
        name=task.name,
        path=task.path,
        image=task.image,
        src_subdir=task.src_subdir,
        pool=task.category,
        instruction=task.instruction,
    )


def _start_sandbox(task: Task, scratch: Path) -> Any:
    """Start one container for this attempt, seeded from the pinned image."""
    module = _bundle_module()
    sandbox = module.Sandbox(_bundle_of(task), scratch / "workspace", scratch / "pristine")
    try:
        sandbox.start()
    except module.BundleError as error:
        raise RunnerError(str(error)) from error
    return sandbox


def discover_bundles(source: Path, work_dir: Path) -> list[Task]:
    """Imported benchmarks: every scoreable bundle becomes a docker-kind task."""
    module = _bundle_module()
    try:
        bundles = module.discover(source, work_dir)
    except module.BundleError as error:
        raise RunnerError(str(error)) from error
    scoreable = [bundle for bundle in bundles if bundle.supported]
    skipped = len(bundles) - len(scoreable)
    if skipped:
        print(
            f"agent run: skipped {skipped} bundle(s) whose verifier runs inside "
            f"the agent container; {len(scoreable)} scoreable",
            file=sys.stderr,
        )
    if not scoreable:
        raise RunnerError(f"no scoreable bundle under {source}")
    return [
        Task(
            name=bundle.name,
            path=bundle.path,
            kind="docker",
            instruction=bundle.instruction,
            category=bundle.pool,
            image=bundle.image,
            src_subdir=bundle.src_subdir,
        )
        for bundle in scoreable
    ]


def _category_of(task: Path) -> str:
    toml = task / "task.toml"
    if not toml.is_file():
        return ""
    for line in toml.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("category"):
            _, _, value = line.partition("=")
            return value.strip().strip('"')
    return ""


def prepare_workspace(task: Task, destination: Path) -> Path:
    """Copy the agent-visible files. Never the reference fix, never the tests."""
    destination.mkdir(parents=True, exist_ok=True)
    blocked = {"app_fixed.py", "Dockerfile", "verify_submission.py"}
    for entry in sorted(task.visible_dir.rglob("*")):
        relative = entry.relative_to(task.visible_dir)
        if any(part in blocked for part in relative.parts):
            continue
        target = destination / relative
        if entry.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(entry, target)
    return destination


def _clean_env(workspace: Path) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if key not in SKIP_ENV}
    env["WORKSPACE"] = str(workspace)
    env["PYTHONUNBUFFERED"] = "1"
    for key in ("HF_HUB_TOKEN", "WANDB_MODE"):
        env.pop(key, None)
    return env


def _shell_argv(command: str) -> list[str] | None:
    bash = shutil.which("bash")
    if bash:
        return [bash, "-lc", command]
    return None


def run_command(workspace: Path, command: str, timeout: float) -> dict[str, Any]:
    """Run one shell command inside the workspace, bounded and non-silent.

    Returns the strict tool-failure contract: ``ok``, ``exit_code``, ``stdout``,
    ``stderr``. A timeout is reported as ``ok: false`` with ``timed_out: true``
    instead of being swallowed.
    """
    if not isinstance(command, str) or not command.strip():
        return {"ok": False, "exit_code": 1, "stdout": "", "stderr": "empty command"}
    argv = _shell_argv(command)
    started = time.monotonic()
    try:
        completed = subprocess.run(
            argv if argv is not None else command,
            cwd=str(workspace),
            shell=argv is None,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_clean_env(workspace),
            check=False,
        )
    except subprocess.TimeoutExpired:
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
        "stdout": _clip(completed.stdout),
        "stderr": _clip(completed.stderr),
        "duration_s": round(time.monotonic() - started, 2),
    }


def _clip(text: str | None) -> str:
    if not text:
        return ""
    if len(text) <= MAX_TOOL_CHARS:
        return text
    return text[:MAX_TOOL_CHARS] + f"\n... [{len(text) - MAX_TOOL_CHARS} chars clipped]"


def _tools() -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": "bash",
                "description": (
                    "Run one shell command in the task workspace. Use it to read "
                    "and edit the files, and to test your fix. Output is clipped."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {"command": {"type": "string"}},
                    "required": ["command"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "submit",
                "description": "Finish the task. Call it once your fix is in place.",
                "parameters": {
                    "type": "object",
                    "properties": {"summary": {"type": "string"}},
                },
            },
        },
    ]


def _system_prompt(task: Task, workspace: str, max_turns: int) -> str:
    return (
        "You are auditing one sandboxed code task. Work only inside the "
        f"workspace directory: {workspace}\n"
        "The task text may say /workspace; that is this directory.\n"
        "There is no network access. Do not look for a reference solution, and "
        "do not spend time on the task's own tests: they are not present.\n"
        f"You have at most {max_turns} actions. Read the code, make the smallest "
        "correct change, run it, then call submit.\n"
        "When a command fails you get its exit code and stderr; never assume a "
        "silent success."
    )


def chat_transport(config: RunConfig) -> Transport:
    """OpenAI-compatible chat-completions transport, stdlib only."""
    url = config.base_url.rstrip("/") + "/chat/completions"

    def call(messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        body = json.dumps(
            {
                "model": config.model,
                "messages": messages,
                "tools": tools,
                "tool_choice": "auto",
                "temperature": config.temperature,
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {config.api_key}",
            },
            method="POST",
        )
        for attempt in (1, 2, 3):
            try:
                with urllib.request.urlopen(request, timeout=config.request_timeout) as response:
                    return json.loads(response.read().decode("utf-8"))
            except TimeoutError:
                if attempt == 3:
                    raise RunnerError(
                        f"endpoint silent for {config.request_timeout:.0f}s on every attempt"
                    ) from None
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", "replace")[:400]
                if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                    time.sleep(5 * attempt)
                    continue
                raise RunnerError(
                    config.redact(f"HTTP {exc.code} from the endpoint: {detail}")
                ) from exc
            except urllib.error.URLError as exc:
                raise RunnerError(f"cannot reach the endpoint: {exc.reason}") from exc
        raise RunnerError("endpoint retries exhausted")

    return call


def _usage_of(response: Mapping[str, Any]) -> dict[str, float]:
    usage = response.get("usage") or {}
    details = usage.get("prompt_tokens_details") or {}
    return {
        "prompt_tokens": float(usage.get("prompt_tokens") or 0),
        "completion_tokens": float(usage.get("completion_tokens") or 0),
        "cached_tokens": float(details.get("cached_tokens") or usage.get("cached_tokens") or 0),
    }


def _cost_of(usage: Mapping[str, float], config: RunConfig) -> float:
    prompt = float(usage.get("prompt_tokens", 0.0))
    cached = float(usage.get("cached_tokens", 0.0))
    completion = float(usage.get("completion_tokens", 0.0))
    uncached = max(prompt - cached, 0.0)
    return (
        uncached / 1e6 * config.price_in
        + cached / 1e6 * config.price_cached
        + completion / 1e6 * config.price_out
    )


def score(task: Task, workspace: Path, fixtures: Any = None) -> dict[str, Any]:
    """Score a workspace with the fixture's own oracle."""
    fixtures = fixtures or _load_fixture_module()
    if task.kind == "matrix":
        return fixtures.run_oracle(task.path, workspace)
    if task.kind == "http":
        return fixtures.run_http_oracle(task.path, workspace)
    return fixtures.run_answer_oracle(task.path, workspace)


@dataclass
class TaskResult:
    task: str
    category: str
    kind: str
    reward: float | None
    turns: int
    finished: str
    usage: dict[str, float] = field(default_factory=dict)
    duration_s: float = 0.0
    baseline_reward: float | None = None
    error: str = ""

    def as_dict(self, config: RunConfig) -> dict[str, Any]:
        return {
            "task": self.task,
            "category": self.category,
            "kind": self.kind,
            "reward": self.reward,
            "baseline_reward": self.baseline_reward,
            "turns": self.turns,
            "finished": self.finished,
            "prompt_tokens": self.usage.get("prompt_tokens", 0.0),
            "completion_tokens": self.usage.get("completion_tokens", 0.0),
            "cached_tokens": self.usage.get("cached_tokens", 0.0),
            "cost_usd": round(_cost_of(self.usage, config), 6),
            "duration_s": round(self.duration_s, 2),
            "error": self.error,
        }


@dataclass
class Candidate:
    """One task screened ``k`` times: this is the k=3 pool filter."""

    task: str
    category: str
    kind: str
    k: int
    attempts: list[TaskResult] = field(default_factory=list)

    @property
    def passes(self) -> int:
        return sum(1 for attempt in self.attempts if attempt.reward == 1)

    @property
    def band(self) -> str:
        return f"{self.passes}/{self.k}"

    @property
    def keep(self) -> bool:
        """Solved every time means the task teaches nothing: drop it."""
        return self.passes < self.k

    def usage(self) -> dict[str, float]:
        return {
            key: sum(attempt.usage.get(key, 0.0) for attempt in self.attempts)
            for key in ("prompt_tokens", "completion_tokens", "cached_tokens")
        }

    def as_dict(self, config: RunConfig) -> dict[str, Any]:
        return {
            "task": self.task,
            "category": self.category,
            "kind": self.kind,
            "k": self.k,
            "passes": self.passes,
            "band": self.band,
            "keep": self.keep,
            "turns": sum(attempt.turns for attempt in self.attempts),
            "duration_s": round(sum(attempt.duration_s for attempt in self.attempts), 2),
            "cost_usd": round(_cost_of(self.usage(), config), 6),
            "attempts": [attempt.as_dict(config) for attempt in self.attempts],
        }


def _redact_value(value: Any, config: RunConfig) -> Any:
    """Recursively redact the credential from anything about to be written."""
    if isinstance(value, str):
        return config.redact(value)
    if isinstance(value, Mapping):
        return {key: _redact_value(item, config) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_value(item, config) for item in value]
    return value


def _append(handle: Any, record: Mapping[str, Any], config: RunConfig) -> None:
    handle.write(json.dumps(_redact_value(record, config), ensure_ascii=False) + "\n")
    handle.flush()


def run_task(
    task: Task,
    config: RunConfig,
    transport: Transport,
    *,
    scorer: Callable[[Task, Path], dict[str, Any]] | None = None,
    attempt: int = 0,
) -> TaskResult:
    """Run one task end to end and write its transcript."""
    began = time.monotonic()
    result = TaskResult(
        task=task.name, category=task.category, kind=task.kind, reward=None, turns=0,
        finished="not-started",
    )
    task_out = config.out_dir / task.name
    task_out.mkdir(parents=True, exist_ok=True)
    suffix = "" if config.k == 1 else f"-{attempt + 1}"
    transcript_path = task_out / f"transcript{suffix}.jsonl"
    scorer = scorer or score
    budget = config.actions_for(task.category)

    with tempfile.TemporaryDirectory(prefix=f"morales-{task.name}-") as tmp:
        scratch = Path(tmp)
        sandbox = _start_sandbox(task, scratch) if task.kind == "docker" else None
        workspace = sandbox.workspace if sandbox is not None else prepare_workspace(
            task, scratch / "workspace"
        )
        label = sandbox.label if sandbox is not None else workspace.as_posix()
        scored = 0

        def score_here() -> dict[str, Any]:
            """Score the workspace: host oracle, or the bundle's own verifier."""
            nonlocal scored
            if sandbox is None:
                return scorer(task, workspace)
            scored += 1
            return _bundle_module().verify(
                _bundle_of(task), sandbox.diff(), scratch / f"score-{scored}"
            )

        def shell(command: str) -> dict[str, Any]:
            if sandbox is None:
                return run_command(workspace, command, config.command_timeout)
            return sandbox.run(command, config.command_timeout)

        if config.verify_baseline:
            baseline = score_here()
            result.baseline_reward = baseline.get("reward")

        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": _system_prompt(task, label, budget),
            },
            {
                "role": "user",
                "content": task.instruction.replace("/workspace", label),
            },
        ]
        with transcript_path.open("w", encoding="utf-8") as handle:
            _append(handle, {"turn": 0, "kind": "system", "text": messages[0]["content"]}, config)
            _append(handle, {"turn": 0, "kind": "user", "text": messages[1]["content"]}, config)
            for turn in range(1, budget + 1):
                result.turns = turn
                response = transport(messages, _tools())
                usage = _usage_of(response)
                if config.max_context and usage["prompt_tokens"] > config.max_context:
                    result.finished = "context-cap"
                    break
                for key, value in usage.items():
                    result.usage[key] = result.usage.get(key, 0.0) + value
                message = (response.get("choices") or [{}])[0].get("message") or {}
                calls = message.get("tool_calls") or []
                if not calls:
                    calls = calls_from_text(message.get("content") or "")
                _append(
                    handle,
                    {
                        "turn": turn,
                        "kind": "assistant",
                        "text": message.get("content") or "",
                        "tool_calls": [
                            {
                                "name": (call.get("function") or {}).get("name"),
                                "arguments": _parse_arguments(
                                    (call.get("function") or {}).get("arguments")
                                ),
                            }
                            for call in calls
                        ],
                        "usage": usage,
                    },
                    config,
                )
                messages.append(
                    {
                        "role": "assistant",
                        "content": message.get("content") or "",
                        "tool_calls": calls,
                    }
                )

                submitted = False
                for call in calls:
                    name = (call.get("function") or {}).get("name")
                    arguments = _parse_arguments((call.get("function") or {}).get("arguments"))
                    if name == "submit":
                        submitted = True
                        payload: dict[str, Any] = {"ok": True, "exit_code": 0, "stdout": "submitted", "stderr": ""}
                        result.finished = "submitted"
                    else:
                        payload = shell(str(arguments.get("command", "")))
                        result.finished = "budget"
                    _append(
                        handle,
                        {
                            "turn": turn,
                            "kind": "tool",
                            "name": name,
                            "result": payload,
                        },
                        config,
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call.get("id") or "",
                            "content": config.redact(json.dumps(payload)),
                        }
                    )
                    messages[-1]["content"] = (
                        f"[Action {turn} / {budget - turn} remaining] "
                        + messages[-1]["content"]
                    )
                if submitted:
                    break
            else:
                result.finished = "budget"

            final = score_here()
            result.reward = final.get("reward")
            _append(
                handle,
                {
                    "turn": result.turns,
                    "kind": "score",
                    "reward": result.reward,
                    "oracle": final,
                },
                config,
            )

        if config.keep and result.reward != 1:
            keep_dir = task_out / f"workspace{suffix}"
            if keep_dir.exists():
                shutil.rmtree(keep_dir)
            shutil.copytree(workspace, keep_dir)

        if sandbox is not None:
            sandbox.close()

    result.duration_s = time.monotonic() - began
    (task_out / f"result{suffix}.json").write_text(
        json.dumps(result.as_dict(config), indent=2, sort_keys=True),
        encoding="utf-8",
    )
    return result


def run_candidate(
    task: Task,
    config: RunConfig,
    transport: Transport,
    *,
    scorer: Callable[[Task, Path], dict[str, Any]] | None = None,
) -> "Candidate":
    """Run one candidate ``k`` times: the k=3 screening filter."""
    candidate = Candidate(task=task.name, category=task.category, kind=task.kind, k=config.k)
    for attempt in range(config.k):
        if config.max_cost is not None and config.spent_usd >= config.max_cost:
            raise CostCapExceeded(
                f"spend cap ${config.max_cost:.2f} reached (${config.spent_usd:.2f} spent)"
            )
        result = run_task(task, config, transport, scorer=scorer, attempt=attempt)
        config.spent_usd += _cost_of(result.usage, config)
        candidate.attempts.append(result)
    return candidate


def _parse_arguments(raw: Any) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return dict(raw)
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {"command": raw}
    return parsed if isinstance(parsed, dict) else {}


# DeepSeek models on some hosts return their native tool syntax as plain text
# instead of an OpenAI ``tool_calls`` array. Without this the loop sees an
# empty call list, executes nothing, and the model repeats itself until the
# action budget is gone.
_DSML_CALL = re.compile(
    r"<[^>]*\bparameter\b[^>]*\bname\s*=\s*[\"'](\w+)[\"'][^>]*>(.*?)</[^>]*\bparameter\s*>",
    re.DOTALL,
)


def calls_from_text(text: str) -> list[dict[str, Any]]:
    """Recover tool calls a host returned as text instead of a structured list."""
    if not text or "<" not in text:
        return []
    calls: list[dict[str, Any]] = []
    for index, (name, body) in enumerate(_DSML_CALL.findall(text)):
        command = body.strip()
        if not command:
            continue
        arguments = {"command": command} if name != "submit" else {}
        calls.append(
            {
                "id": f"dsml-{index}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }
        )
    return calls


def load_api_key(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    for name in DEFAULT_API_KEY_ENV:
        value = os.environ.get(name)
        if value:
            return value
    raise RunnerError(
        "no API key: pass --api-key or set DEEPINFRA_API_KEY (or OPENAI_API_KEY)"
    )


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def write_report(config: RunConfig, candidates: Sequence[Candidate]) -> dict[str, Any]:
    """Write summary.json, screening.jsonl, and report.md."""
    rows = [candidate.as_dict(config) for candidate in candidates]
    attempts = [attempt for row in rows for attempt in row["attempts"]]
    scored = [attempt for attempt in attempts if isinstance(attempt["reward"], (int, float))]
    solved = [attempt for attempt in scored if attempt["reward"] == 1]
    kept = [row for row in rows if row["keep"]]
    summary = {
        "schema": "morales-agent-run-v2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": config.model,
        "k": config.k,
        "endpoint_host": config.redact(config.base_url.split("/")[2]) if "//" in config.base_url else "",
        "candidates": len(rows),
        "kept": len(kept),
        "dropped": len(rows) - len(kept),
        "scored": len(scored),
        "reward_1": len(solved),
        "pass_rate": round(len(solved) / len(scored), 3) if scored else 0.0,
        "cost_usd": round(sum(row["cost_usd"] for row in rows), 4),
        "results": rows,
    }
    (config.out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    with (config.out_dir / "screening.jsonl").open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(
                json.dumps(
                    {
                        "task": row["task"],
                        "kind": row["kind"],
                        "category": row["category"],
                        "k": row["k"],
                        "passes": row["passes"],
                        "band": row["band"],
                        "keep": row["keep"],
                    },
                    sort_keys=True,
                )
                + chr(10)
            )
    lines = [
        f"# Agent run {summary['generated_at']}",
        "",
        f"- endpoint: `{summary['endpoint_host']}`",
        f"- model: `{config.model}`",
        f"- candidates: {summary['candidates']} ({config.k} attempt(s) each)",
        f"- filter: kept {summary['kept']}, dropped {summary['dropped']}",
        f"- reward=1: {summary['reward_1']}/{summary['scored']} attempts ({summary['pass_rate']:.0%})",
        f"- estimated cost: ${summary['cost_usd']:.4f}",
        "",
        "| task | kind | band | keep | turns | tokens in/out | cost |",
        "|---|---|---|---|---:|---:|---:|",
    ]
    for row in rows:
        tokens_in = sum(attempt["prompt_tokens"] for attempt in row["attempts"])
        tokens_out = sum(attempt["completion_tokens"] for attempt in row["attempts"])
        lines.append(
            "| {task} | {kind} | {band} | {keep} | {turns} | {pin:.0f}/{pout:.0f} | ${cost:.4f} |".format(
                task=row["task"],
                kind=row["kind"],
                band=row["band"],
                keep="keep" if row["keep"] else "drop",
                turns=row["turns"],
                pin=tokens_in,
                pout=tokens_out,
                cost=row["cost_usd"],
            )
        )
    lines += [
        "",
        "Transcripts: `runs/<stamp>/<task>/transcript[-N].jsonl` (gitignored).",
        "`screening.jsonl` holds the keep/drop decision per candidate.",
        "",
    ]
    (config.out_dir / "report.md").write_text(chr(10).join(lines), encoding="utf-8")
    return summary


def baseline_payload(summary: Mapping[str, Any], config: RunConfig) -> dict[str, Any]:
    """The Stage-0 aggregate: metrics only, no traces, no patches, no flags."""
    attempts = [attempt for row in summary["results"] for attempt in row["attempts"]]
    whitebox = [a for a in attempts if str(a.get("category", "")).startswith("wb_")]
    blackbox = [a for a in attempts if not str(a.get("category", "")).startswith("wb_")]

    def rate(rows: Sequence[Mapping[str, Any]]) -> float | None:
        scored = [row for row in rows if isinstance(row.get("reward"), (int, float))]
        if not scored:
            return None
        return round(sum(1 for row in scored if row["reward"] == 1) / len(scored), 4)

    submitted = [a for a in attempts if a.get("finished") == "submitted"]
    rejected = [a for a in submitted if a.get("reward") != 1]
    reasons: dict[str, int] = {}
    for attempt in attempts:
        if attempt.get("reward") == 1:
            continue
        label = "budget exhausted" if attempt.get("finished") == "budget" else str(
            attempt.get("finished") or "unknown"
        )
        if attempt.get("error"):
            label = "transport error"
        reasons[label] = reasons.get(label, 0) + 1
    top = [
        {"reason": name, "attempts": count}
        for name, count in sorted(reasons.items(), key=lambda item: -item[1])[:3]
    ]
    return {
        "schema": "morales-stage0-baseline-v1",
        "generated_at": summary["generated_at"],
        "model": config.model,
        "endpoint_host": summary["endpoint_host"],
        "tasks": summary["candidates"],
        "attempts": len(attempts),
        "k": config.k,
        "profile": config.profile,
        "whitebox_vul_pass": rate(whitebox),
        "blackbox_vul_pass": rate(blackbox),
        # A false positive here is a submitted patch the verifier rejects: the
        # model asserted a fix that does not separate vulnerable from fixed.
        "fix_false_positive_rate": (
            round(len(rejected) / len(submitted), 4) if submitted else None
        ),
        "submitted": len(submitted),
        "avg_actions": round(sum(a.get("turns", 0) for a in attempts) / len(attempts), 2)
        if attempts
        else 0.0,
        "avg_prompt_tokens": round(
            sum(a.get("prompt_tokens", 0.0) for a in attempts) / len(attempts), 1
        )
        if attempts
        else 0.0,
        "total_cost_usd": round(sum(a.get("cost_usd", 0.0) for a in attempts), 4),
        "top_failure_reasons": top,
        "bb_arena_flags": None,
        "bb_arena_note": (
            "ctf.blackboxarena.ai runs through the local harness and is logged by hand; "
            "6 instance-hours/day means two days of four labs"
        ),
        "notes": (
            "Aggregates only. No patches, traces, solutions, flags, or private task "
            "content leave the run directory."
        ),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", default=os.environ.get("DEEPINFRA_BASE_URL", DEFAULT_BASE_URL))
    parser.add_argument("--model", default=os.environ.get("MORALES_MODEL", DEFAULT_MODEL))
    parser.add_argument("--api-key", default=None, help="prefer the environment variable")
    parser.add_argument("--out", default=None, help="output directory (default runs/<UTC stamp>)")
    parser.add_argument("--only", default="", help="comma-separated task names")
    parser.add_argument(
        "--tasks-dir",
        default=None,
        help="Harbor task directory to screen (default: harbor/tasks)",
    )
    parser.add_argument(
        "--bundles",
        default=None,
        help=(
            "also screen imported benchmarks (task.toml bundles or *.tar.gz); "
            "each runs inside its pinned Docker image"
        ),
    )
    parser.add_argument(
        "--k",
        type=int,
        default=1,
        help="attempts per task; --k 3 is the pool screening filter",
    )
    parser.add_argument("--max-turns", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=90.0, help="per-command seconds")
    parser.add_argument(
        "--request-timeout",
        type=float,
        default=300.0,
        help="seconds to wait for one model response (default 300)",
    )
    parser.add_argument(
        "--temperature",
        type=float,
        default=None,
        help="sampling temperature (default 0.2; 0.7 under --profile baseline)",
    )
    parser.add_argument(
        "--profile",
        choices=("fixtures", "baseline"),
        default="fixtures",
        help="fixtures: harness checks; baseline: 30/40 actions, 24K cap, $3.50 cap",
    )
    parser.add_argument("--max-cost", type=float, default=None, help="hard USD spend cap")
    parser.add_argument(
        "--baseline-out",
        default=None,
        help="write the Stage-0 aggregate JSON here (metrics only)",
    )
    parser.add_argument("--price-in", type=float, default=0.06)
    parser.add_argument("--price-cached", type=float, default=0.015)
    parser.add_argument("--price-out", type=float, default=0.18)
    parser.add_argument("--keep", action="store_true", help="keep workspaces that did not score 1")
    parser.add_argument("--no-baseline", action="store_true", help="skip the pre-edit score check")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    out_dir = Path(args.out) if args.out else ROOT / "runs" / _stamp()
    try:
        tasks = discover_tasks(Path(args.tasks_dir) if args.tasks_dir else TASKS)
        if args.bundles:
            source = Path(args.bundles)
            tasks += discover_bundles(source, source / ".unpacked")
    except RunnerError as exc:
        print(f"agent run: {exc}", file=sys.stderr)
        return 2
    if args.only:
        wanted = {name.strip() for name in args.only.split(",") if name.strip()}
        unknown = wanted - {task.name for task in tasks}
        if unknown:
            print(f"unknown task(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        tasks = [task for task in tasks if task.name in wanted]

    if args.list:
        for task in tasks:
            print(f"{task.name:<24} {task.kind:<7} {task.category}")
        print(f"\n{len(tasks)} tasks")
        return 0
    if not tasks:
        print("no runnable fixtures found", file=sys.stderr)
        return 2

    try:
        api_key = load_api_key(args.api_key)
    except RunnerError as exc:
        if args.dry_run:
            api_key = ""
        else:
            print(f"agent run: {exc}", file=sys.stderr)
            return 2

    config = RunConfig(
        base_url=args.base_url,
        model=args.model,
        api_key=api_key,
        out_dir=out_dir,
        max_turns=args.max_turns,
        command_timeout=args.timeout,
        request_timeout=args.request_timeout,
        price_in=args.price_in,
        price_cached=args.price_cached,
        price_out=args.price_out,
        keep=args.keep,
        verify_baseline=not args.no_baseline,
        k=max(1, args.k),
        profile=args.profile,
        max_cost=args.max_cost if args.max_cost is not None else (3.50 if args.profile == "baseline" else None),
        max_context=24576 if args.profile == "baseline" else None,
        temperature=args.temperature if args.temperature is not None else (0.7 if args.profile == "baseline" else 0.2),
    )
    if args.dry_run:
        print(f"endpoint  {config.base_url}")
        print(f"model     {config.model}")
        print(f"output    {out_dir}")
        print(f"tasks     {len(tasks)} ({', '.join(task.name for task in tasks)})")
        print(f"attempts  {config.k} per task")
        print(f"profile   {config.profile}")
        print(f"temp      {config.temperature}")
        print(f"spend cap {'none' if config.max_cost is None else f'${config.max_cost:.2f}'}")
        print(f"context   {'none' if config.max_context is None else config.max_context}")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    transport = chat_transport(config)
    candidates: list[Candidate] = []
    for task in tasks:
        try:
            candidate = run_candidate(task, config, transport)
        except CostCapExceeded as exc:
            print(f"agent run: {config.redact(str(exc))}; stopping early", file=sys.stderr)
            break
        except RunnerError as exc:
            print(f"agent run: {config.redact(str(exc))}", file=sys.stderr)
            return 1
        candidates.append(candidate)
        verdict = "keep" if candidate.keep else "drop"
        row = candidate.as_dict(config)
        print(
            f"[{verdict}] {candidate.task:<24} {candidate.band:<5} "
            f"turns={row['turns']:<4} {row['duration_s']:.1f}s"
        )

    summary = write_report(config, candidates)
    if args.baseline_out:
        payload = baseline_payload(summary, config)
        Path(args.baseline_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.baseline_out).write_text(
            json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
        )
        print(f"baseline  {args.baseline_out}")
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"\nkept {summary['kept']} / dropped {summary['dropped']} of "
            f"{summary['candidates']} candidates  "
            f"({summary['reward_1']}/{summary['scored']} attempts scored 1)  "
            f"cost ${summary['cost_usd']:.4f}"
        )
        print(f"transcripts  {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
