"""Agent runner: discovery, workspace isolation, transcript, budget, redaction."""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "morales_agent_run", ROOT / "scripts" / "agent_run.py"
)
assert SPEC and SPEC.loader
agent = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = agent
SPEC.loader.exec_module(agent)


def bash_response(command: str, prompt: int = 100, completion: int = 10):
    return {
        "choices": [
            {
                "message": {
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "function": {
                                "name": "bash",
                                "arguments": json.dumps({"command": command}),
                            },
                        }
                    ],
                }
            }
        ],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion},
    }


def submit_response():
    return {
        "choices": [
            {
                "message": {
                    "content": "",
                    "tool_calls": [
                        {"id": "call_s", "function": {"name": "submit", "arguments": "{}"}}
                    ],
                }
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 2},
    }


class DiscoveryTests(unittest.TestCase):
    def test_every_host_runnable_fixture_is_found(self) -> None:
        tasks = agent.discover_tasks()
        names = {task.name for task in tasks}
        self.assertEqual(len(tasks), 21)
        for expected in ("authz-idor", "web-idor-http", "incident-triage"):
            self.assertIn(expected, names)
        # Docker-only and inventory fixtures carry no host oracle.
        self.assertNotIn("heap-oob-differential", names)
        self.assertNotIn("offline-inventory", names)

    def test_kinds_match_the_oracles(self) -> None:
        kinds = {task.name: task.kind for task in agent.discover_tasks()}
        self.assertEqual(kinds["authz-idor"], "matrix")
        self.assertEqual(kinds["web-idor-http"], "http")
        self.assertEqual(kinds["incident-triage"], "answer")


class WorkspaceTests(unittest.TestCase):
    def _prepare(self, name: str) -> Path:
        task = next(t for t in agent.discover_tasks() if t.name == name)
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        return agent.prepare_workspace(task, tmp / "workspace")

    def test_reference_fix_and_tests_are_never_copied(self) -> None:
        workspace = self._prepare("authz-idor")
        self.assertTrue((workspace / "app.py").is_file())
        self.assertFalse((workspace / "app_fixed.py").exists())
        self.assertFalse((workspace / "Dockerfile").exists())
        self.assertFalse((workspace.parent / "tests").exists())

    def test_artifact_task_copies_only_evidence(self) -> None:
        workspace = self._prepare("incident-triage")
        self.assertTrue((workspace / "evidence").is_dir())
        self.assertFalse((workspace / "Dockerfile").exists())


class ApiKeyTests(unittest.TestCase):
    def test_explicit_key_wins(self) -> None:
        self.assertEqual(agent.load_api_key("explicit"), "explicit")

    def test_environment_fallback(self) -> None:
        old = {name: os.environ.get(name) for name in agent.DEFAULT_API_KEY_ENV}
        try:
            os.environ.pop("DEEPINFRA_API_KEY", None)
            os.environ["OPENAI_API_KEY"] = "from-env"
            self.assertEqual(agent.load_api_key(), "from-env")
        finally:
            for name, value in old.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    def test_missing_key_names_the_variable(self) -> None:
        old = {name: os.environ.pop(name, None) for name in agent.DEFAULT_API_KEY_ENV}
        try:
            with self.assertRaises(agent.RunnerError) as caught:
                agent.load_api_key()
            self.assertIn("DEEPINFRA_API_KEY", str(caught.exception))
        finally:
            for name, value in old.items():
                if value is not None:
                    os.environ[name] = value


class RunTaskTests(unittest.TestCase):
    def _config(self, out_dir: Path, **overrides) -> "agent.RunConfig":
        defaults = dict(
            base_url="https://api.example.invalid/v1",
            model="deepseek-ai/DeepSeek-V4-Flash-0731",
            api_key="sk-test-secret",
            out_dir=out_dir,
            max_turns=3,
            verify_baseline=False,
        )
        defaults.update(overrides)
        return agent.RunConfig(**defaults)

    def _task(self, name: str = "authz-idor") -> "agent.Task":
        return next(t for t in agent.discover_tasks() if t.name == name)

    def test_transcript_is_written_and_redacted(self) -> None:
        def transport(messages, tools):
            return bash_response("echo sk-test-secret")

        def scorer(task, workspace):
            return {"reward": 1}

        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(Path(tmp))
            result = agent.run_task(self._task(), config, transport, scorer=scorer)
            self.assertEqual(result.reward, 1)
            text = (Path(tmp) / "authz-idor" / "transcript.jsonl").read_text(encoding="utf-8")
            self.assertNotIn("sk-test-secret", text)
            self.assertIn("<REDACTED_API_KEY>", text)
            self.assertEqual(result.finished, "budget")

    def test_submit_ends_the_loop(self) -> None:
        calls = []

        def transport(messages, tools):
            calls.append(messages)
            return submit_response()

        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(Path(tmp))
            result = agent.run_task(
                self._task(), config, transport, scorer=lambda t, w: {"reward": 1}
            )
            self.assertEqual(len(calls), 1)
            self.assertEqual(result.finished, "submitted")
            self.assertEqual(result.turns, 1)

    def test_budget_marker_is_prefixed_on_tool_output(self) -> None:
        calls = []

        def transport(messages, tools):
            calls.append(list(messages))
            return bash_response("echo hi")

        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(Path(tmp), max_turns=2)
            agent.run_task(self._task(), config, transport, scorer=lambda t, w: {"reward": 0})
            tool_message = calls[1][-1]
            self.assertEqual(tool_message["role"], "tool")
            self.assertTrue(tool_message["content"].startswith("[Action 1 / 1 remaining] "))
            self.assertEqual(len(calls), 2)

    def test_baseline_runs_before_the_agent(self) -> None:
        rewards = []

        def scorer(task, workspace):
            rewards.append(0 if not rewards else 1)
            return {"reward": rewards[-1]}

        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(Path(tmp), verify_baseline=True)
            result = agent.run_task(
                self._task(), config, lambda m, t: submit_response(), scorer=scorer
            )
            self.assertEqual(rewards, [0, 1])
            self.assertEqual(result.baseline_reward, 0)


class TransportTests(unittest.TestCase):
    """The HTTP client is the only piece that talks to the outside world."""

    def _serve(self, status: int, body: bytes):
        import http.server
        import threading

        seen = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - stdlib name
                length = int(self.headers.get("Content-Length", "0"))
                seen["body"] = json.loads(self.rfile.read(length))
                seen["auth"] = self.headers.get("Authorization")
                seen["path"] = self.path
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # keep the test output clean
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server, seen

    def _config(self, port: int, key: str = "sk-local") -> "agent.RunConfig":
        return agent.RunConfig(
            base_url=f"http://127.0.0.1:{port}/v1",
            model="deepseek-ai/DeepSeek-V4-Flash-0731",
            api_key=key,
            out_dir=Path(tempfile.mkdtemp()),
        )

    def test_request_shape_and_bearer_token(self) -> None:
        server, seen = self._serve(200, b'{"choices": [{"message": {"content": "hi"}}]}')
        port = server.server_address[1]
        transport = agent.chat_transport(self._config(port))
        response = transport([{"role": "user", "content": "ping"}], agent._tools())
        self.assertEqual(response["choices"][0]["message"]["content"], "hi")
        self.assertEqual(seen["auth"], "Bearer sk-local")
        self.assertEqual(seen["path"], "/v1/chat/completions")
        self.assertEqual(seen["body"]["model"], "deepseek-ai/DeepSeek-V4-Flash-0731")
        self.assertEqual(seen["body"]["tools"][0]["function"]["name"], "bash")

    def test_http_error_is_redacted(self) -> None:
        server, _ = self._serve(500, b'{"error": "boom sk-local"}')
        port = server.server_address[1]
        transport = agent.chat_transport(self._config(port))
        with self.assertRaises(agent.RunnerError) as caught:
            transport([{"role": "user", "content": "ping"}], agent._tools())
        self.assertIn("HTTP 500", str(caught.exception))
        self.assertNotIn("sk-local", str(caught.exception))


class CommandContractTests(unittest.TestCase):
    def test_failure_surfaces_exit_code_and_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload = agent.run_command(Path(tmp), "exit 3", 30)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["exit_code"], 3)

    def test_empty_command_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload = agent.run_command(Path(tmp), "   ", 30)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["stderr"], "empty command")

    def test_api_key_is_not_exported_to_the_sandbox(self) -> None:
        old = os.environ.get("DEEPINFRA_API_KEY")
        os.environ["DEEPINFRA_API_KEY"] = "sk-test-secret"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                payload = agent.run_command(Path(tmp), "env", 30)
                self.assertNotIn("sk-test-secret", payload["stdout"])
        finally:
            if old is None:
                os.environ.pop("DEEPINFRA_API_KEY", None)
            else:
                os.environ["DEEPINFRA_API_KEY"] = old


class ScoringIntegrationTests(unittest.TestCase):
    """The runner scores with the fixture's real oracle, not a stub."""

    def test_real_oracle_moves_from_zero_to_one(self) -> None:
        import subprocess

        task = next(t for t in agent.discover_tasks() if t.name == "authz-idor")
        with tempfile.TemporaryDirectory() as tmp:
            workspace = agent.prepare_workspace(task, Path(tmp) / "ws")
            before = agent.score(task, workspace)
            self.assertEqual(before.get("reward"), 0, before)
            env = {
                **os.environ,
                "FIXTURE_DIR": str(task.path / "environment"),
                "WORKSPACE": str(workspace),
            }
            solved = subprocess.run(
                ["sh", str(task.path / "solution" / "solve.sh")],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(solved.returncode, 0, solved.stderr)
            after = agent.score(task, workspace)
            self.assertEqual(after.get("reward"), 1, after)


class ActionBudgetTests(unittest.TestCase):
    """--profile baseline: 30 actions on white-box work, 40 on black-box."""

    def _config(self, out_dir: Path) -> "agent.RunConfig":
        return agent.RunConfig(
            base_url="https://api.example.invalid/v1",
            model="m",
            api_key="sk-test-secret",
            out_dir=out_dir,
            profile="baseline",
        )

    def test_white_box_prefix_gets_thirty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self._config(Path(tmp)).actions_for("wb_auth_logic"), 30)

    def test_black_box_prefix_gets_forty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self._config(Path(tmp)).actions_for("bb_ssrf_decoy"), 40)

    def test_imported_patch_pool_counts_as_white_box(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self._config(Path(tmp)).actions_for("defensive_repo_patch"), 30)

    def test_fixtures_profile_keeps_max_turns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = agent.RunConfig(
                base_url="https://api.example.invalid/v1",
                model="m",
                api_key="k",
                out_dir=Path(tmp),
                max_turns=7,
            )
            self.assertEqual(config.actions_for("bb_web_api"), 7)


class ScreeningTests(unittest.TestCase):
    """The k=3 pool filter: keep 0/3-2/3, drop 3/3."""

    def _config(self, out_dir: Path, k: int) -> "agent.RunConfig":
        return agent.RunConfig(
            base_url="https://api.example.invalid/v1",
            model="m",
            api_key="sk-test-secret",
            out_dir=out_dir,
            max_turns=1,
            verify_baseline=False,
            k=k,
        )

    def _task(self) -> "agent.Task":
        return next(t for t in agent.discover_tasks() if t.name == "authz-idor")

    def test_solved_every_time_is_dropped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            candidate = agent.run_candidate(
                self._task(),
                self._config(Path(tmp), k=3),
                lambda m, t: submit_response(),
                scorer=lambda task, workspace: {"reward": 1},
            )
            self.assertEqual(candidate.band, "3/3")
            self.assertFalse(candidate.keep)

    def test_partial_band_is_kept(self) -> None:
        outcomes = iter([1, 0, 0])

        def scorer(task, workspace):
            return {"reward": next(outcomes)}

        with tempfile.TemporaryDirectory() as tmp:
            candidate = agent.run_candidate(
                self._task(),
                self._config(Path(tmp), k=3),
                lambda m, t: submit_response(),
                scorer=scorer,
            )
            self.assertEqual(candidate.band, "1/3")
            self.assertTrue(candidate.keep)
            # one transcript per attempt, not one overwritten file
            per_attempt = sorted((Path(tmp) / "authz-idor").glob("transcript-*.jsonl"))
            self.assertEqual(len(per_attempt), 3)

    def test_screening_file_records_the_decision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            made = []
            for name, reward in (("a", 1), ("b", 0)):
                task = agent.Task(
                    name=name, path=ROOT / "harbor" / "tasks" / "authz-idor",
                    kind="matrix", instruction="x", category="c",
                )
                made.append(
                    agent.Candidate(
                        task=name, category="c", kind="matrix", k=1,
                        attempts=[agent.TaskResult(
                            task=name, category="c", kind="matrix",
                            reward=reward, turns=1, finished="submitted",
                        )],
                    )
                )
            config = self._config(Path(tmp), k=1)
            summary = agent.write_report(config, made)
            self.assertEqual(summary["kept"], 1)
            self.assertEqual(summary["dropped"], 1)
            lines = (Path(tmp) / "screening.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            decisions = {json.loads(line)["task"]: json.loads(line)["keep"] for line in lines}
            self.assertEqual(decisions, {"a": False, "b": True})


class BaselineProfileTests(unittest.TestCase):
    """Guardrails the Stage-0 baseline plan asks for."""

    def _config(self, out_dir: Path, **overrides) -> "agent.RunConfig":
        defaults = dict(
            base_url="https://api.example.invalid/v1",
            model="m",
            api_key="sk-test-secret",
            out_dir=out_dir,
            profile="baseline",
            verify_baseline=False,
        )
        defaults.update(overrides)
        return agent.RunConfig(**defaults)

    def _task(self, name: str = "authz-idor") -> "agent.Task":
        return next(t for t in agent.discover_tasks() if t.name == name)

    def test_action_budget_splits_by_category(self) -> None:
        config = self._config(Path("."))
        self.assertEqual(config.actions_for("wb_auth_logic"), 30)
        self.assertEqual(config.actions_for("bb_web_api"), 40)
        self.assertEqual(self._config(Path("."), profile="fixtures").actions_for("wb_auth_logic"), 20)

    def test_spend_cap_stops_before_overspending(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(agent.CostCapExceeded):
                agent.run_candidate(
                    self._task(),
                    self._config(Path(tmp), k=3, max_cost=1e-6),
                    lambda m, t: submit_response(),
                    scorer=lambda task, workspace: {"reward": 1},
                )

    def test_context_cap_ends_the_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = agent.run_task(
                self._task(),
                self._config(Path(tmp), max_context=50),
                lambda m, t: bash_response("echo hi", prompt=100),
                scorer=lambda task, workspace: {"reward": 0},
            )
            self.assertEqual(result.finished, "context-cap")
            self.assertEqual(result.turns, 1)

    def test_baseline_payload_is_aggregates_only(self) -> None:
        solved = agent.TaskResult(
            task="a", category="wb_auth_logic", kind="matrix", reward=1,
            turns=4, finished="submitted", usage={"prompt_tokens": 1000.0, "completion_tokens": 100.0},
        )
        rejected = agent.TaskResult(
            task="b", category="bb_web_api", kind="http", reward=0,
            turns=40, finished="budget", usage={"prompt_tokens": 2000.0, "completion_tokens": 200.0},
        )
        candidates = [
            agent.Candidate(task="a", category="wb_auth_logic", kind="matrix", k=1, attempts=[solved]),
            agent.Candidate(task="b", category="bb_web_api", kind="http", k=1, attempts=[rejected]),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(Path(tmp))
            summary = agent.write_report(config, candidates)
            payload = agent.baseline_payload(summary, config)
        self.assertEqual(payload["whitebox_vul_pass"], 1.0)
        self.assertEqual(payload["blackbox_vul_pass"], 0.0)
        self.assertEqual(payload["fix_false_positive_rate"], 0.0)  # never submitted on b
        self.assertEqual(payload["submitted"], 1)
        self.assertEqual(payload["avg_actions"], 22.0)
        self.assertEqual(payload["top_failure_reasons"][0]["reason"], "budget exhausted")
        self.assertIsNone(payload["bb_arena_flags"])
        self.assertNotIn("sk-test-secret", json.dumps(payload))



class TextToolCallTests(unittest.TestCase):
    """A host that returns native tool syntax as text must still be driven."""

    @staticmethod
    def _markup(name: str, body: str) -> str:
        bar = chr(0xFF5C)
        return f"<{bar}DSML{bar}parameter name=\"{name}\">{body}</{bar}DSML{bar}parameter>"

    def test_dsml_command_becomes_a_call(self) -> None:
        command = "cd /src/jsoncpp && sed -n '470,545p' src/lib_json/json_reader.cpp"
        calls = agent.calls_from_text(self._markup("bash", command))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["function"]["name"], "bash")
        self.assertEqual(json.loads(calls[0]["function"]["arguments"])["command"], command)

    def test_submit_and_prose(self) -> None:
        submit = agent.calls_from_text(self._markup("submit", "done"))
        self.assertEqual(submit[0]["function"]["name"], "submit")
        self.assertEqual(agent.calls_from_text("no call here"), [])


class ReportTests(unittest.TestCase):
    def test_cost_uses_the_three_rates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = agent.RunConfig(
                base_url="https://api.example.invalid/v1",
                model="m",
                api_key="k",
                out_dir=Path(tmp),
                price_in=0.06,
                price_cached=0.015,
                price_out=0.18,
            )
            usage = {
                "prompt_tokens": 2_000_000.0,
                "completion_tokens": 1_000_000.0,
                "cached_tokens": 1_000_000.0,
            }
            # 1M uncached at 0.06 + 1M cached at 0.015 + 1M out at 0.18
            self.assertAlmostEqual(agent._cost_of(usage, config), 0.255, places=6)

    def test_report_has_no_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = agent.RunConfig(
                base_url="https://api.example.invalid/v1",
                model="m",
                api_key="sk-test-secret",
                out_dir=Path(tmp),
            )
            attempt = agent.TaskResult(
                task="authz-idor", category="wb_auth_logic", kind="matrix",
                reward=1, turns=2, finished="submitted",
            )
            candidate = agent.Candidate(
                task="authz-idor", category="wb_auth_logic", kind="matrix",
                k=1, attempts=[attempt],
            )
            summary = agent.write_report(config, [candidate])
            self.assertEqual(summary["reward_1"], 1)
            self.assertTrue((Path(tmp) / "summary.json").is_file())
            report = (Path(tmp) / "report.md").read_text(encoding="utf-8")
            self.assertIn("authz-idor", report)
            self.assertNotIn("sk-test-secret", report)

    def test_unknown_task_is_refused(self) -> None:
        self.assertEqual(agent.main(["--only", "does-not-exist", "--list"]), 2)


if __name__ == "__main__":
    unittest.main()
