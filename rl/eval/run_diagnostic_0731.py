"""100-task DeepInfra diagnostic for the 0731 student (aggregate JSON only).

The public runner is plan-only by default. Execution requires a private
task file (JSONL with ``task_id``/``category``/``prompt`` -- never bundled),
``DEEPINFRA_API_KEY`` in the environment (never logged or written), an
explicit authorization flag, and an injected verifier callable. Results are
aggregate counts only: no prompts, completions, traces or solutions are
written to ``stage0_0731_baseline.json``.
"""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

__all__ = [
    "MODEL",
    "DEEPINFRA_URL",
    "DEFAULT_OUTPUT",
    "diagnostic_plan",
    "run_diagnostic",
    "write_aggregate",
    "main",
]

MODEL = "deepseek-ai/DeepSeek-V4-Flash-0731"
DEEPINFRA_URL = "https://api.deepinfra.com/v1/openai/chat/completions"
DEFAULT_OUTPUT = Path(__file__).resolve().parent / "results" / "stage0_0731_baseline.json"
N_TASKS = 100

Transport = Callable[..., Any]
Verifier = Callable[[Mapping[str, Any], str], float]


def diagnostic_plan(*, n_tasks: int = N_TASKS) -> dict[str, Any]:
    """Side-effect-free plan for the 100-task student diagnostic."""
    return {
        "schema": "cyber-diagnostic-0731-plan-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": MODEL,
        "backend": "deepinfra",
        "n_tasks": int(n_tasks),
        "mode": "plan",
        "authorization_required": True,
        "output": str(DEFAULT_OUTPUT),
        "restrictions": [
            "aggregate JSON only: no prompts, completions, traces or solutions",
            "API key comes from DEEPINFRA_API_KEY and is never logged",
            "task file is private and supplied at runtime; nothing is bundled",
        ],
    }


def _extract_content(body: Any) -> str:
    if isinstance(body, Mapping):
        choices = body.get("choices")
        if isinstance(choices, (list, tuple)) and choices and isinstance(choices[0], Mapping):
            message = choices[0].get("message")
            if isinstance(message, Mapping) and isinstance(message.get("content"), str):
                return message["content"]
        if isinstance(body.get("content"), str):
            return body["content"]
    return ""


def run_diagnostic(
    tasks: Sequence[Mapping[str, Any]],
    *,
    transport: Transport | None = None,
    verifier: Verifier | None = None,
    api_key: str | None = None,
    model: str = MODEL,
    url: str = DEEPINFRA_URL,
) -> dict[str, Any]:
    """Run tasks through an injected transport; return aggregate counts.

    ``transport`` is ``(url, payload, headers) -> response body`` (mapping or
    object with ``json()``). A task passes only when ``verifier`` returns
    ``>= 1.0``; without a verifier every reward is reported as unverifiable
    (``passes`` stays 0 and ``unverified`` counts them) rather than guessed.
    """
    if transport is None:
        raise ValueError("execution requires an injected transport")
    key = api_key if api_key is not None else os.environ.get("DEEPINFRA_API_KEY", "")
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    passed = 0
    completed = 0
    unverified = 0
    by_category: dict[str, dict[str, int]] = {}
    for task in tasks:
        category = str(task.get("category") or "unknown")
        bucket = by_category.setdefault(category, {"tasks": 0, "passes": 0})
        bucket["tasks"] += 1
        prompt = str(task.get("prompt") or "")
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.0,
        }
        body = transport(url, payload, headers)
        if hasattr(body, "json") and not isinstance(body, Mapping):
            body = body.json()
        content = _extract_content(body)
        if content:
            completed += 1
        if verifier is None:
            unverified += 1
            continue
        reward = float(verifier(task, content))
        if reward >= 1.0:
            passed += 1
            bucket["passes"] += 1
    n = len(tasks)
    return {
        "schema": "cyber-diagnostic-0731-result-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": model,
        "backend": "deepinfra",
        "mode": "executed",
        "n_tasks": n,
        "completed": completed,
        "passes": passed,
        "pass_at_1": (passed / n) if n else 0.0,
        "unverified": unverified,
        "by_category": by_category,
    }


def write_aggregate(result: Mapping[str, Any], path: str | Path = DEFAULT_OUTPUT) -> Path:
    """Write aggregate counts only (never prompts/completions)."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(dict(result), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return destination


def _load_tasks(path: str | Path) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    with Path(path).open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                record = json.loads(line)
                if isinstance(record, dict):
                    tasks.append(record)
    return tasks


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="0731 DeepInfra diagnostic (100 tasks).")
    parser.add_argument("--dry-run", action="store_true", help="plan only (default)")
    parser.add_argument("--execute", action="store_true", help="run via injected live transport")
    parser.add_argument("--i-have-authorization", action="store_true")
    parser.add_argument("--tasks", default=None, help="private task JSONL (never bundled)")
    parser.add_argument(
        "--verifier",
        default=None,
        help="private verifier as module.path:callable(task, content) -> float",
    )
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--n-tasks", type=int, default=N_TASKS)
    args = parser.parse_args(argv)

    if not args.execute or args.dry_run:
        print(json.dumps(diagnostic_plan(n_tasks=args.n_tasks), indent=2, sort_keys=True))
        return 0
    if not args.i_have_authorization:
        parser.error("--execute requires --i-have-authorization")
    if not args.tasks:
        parser.error("--execute requires --tasks <private JSONL>")
    if not os.environ.get("DEEPINFRA_API_KEY"):
        print("error: DEEPINFRA_API_KEY is not set", flush=True)
        return 2
    if not args.verifier:
        print(
            "error: --execute requires --verifier module.path:callable; "
            "without a verifier every task would be reported unverified",
            flush=True,
        )
        return 2
    try:
        import importlib

        _mod_name, _, _attr = args.verifier.partition(":")
        if not _mod_name or not _attr:
            raise ValueError("verifier must be 'module.path:callable'")
        verifier = getattr(importlib.import_module(_mod_name), _attr)
    except (ImportError, AttributeError, ValueError) as exc:
        print(f"error: cannot load verifier: {exc}", flush=True)
        return 2

    def _live_transport(url: str, payload: dict[str, Any], headers: dict[str, str]) -> Any:  # pragma: no cover
        import urllib.request

        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310 - authorized live run
            return json.loads(response.read().decode("utf-8"))

    tasks = _load_tasks(args.tasks)[: args.n_tasks]
    result = run_diagnostic(tasks, transport=_live_transport, verifier=verifier)
    write_aggregate(result, args.output)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
