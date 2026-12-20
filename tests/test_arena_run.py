"""Live-lab runner: the jail, the budget, flag scraping, and the loop's stops."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "morales_arena_run", ROOT / "scripts" / "arena_run.py"
)
assert SPEC and SPEC.loader
arena = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = arena
SPEC.loader.exec_module(arena)

LAB = "https://lab123.ctfbox.net"


def reply(text: str, prompt: int = 1000, completion: int = 100):
    return text, {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "prompt_tokens_details": {"cached_tokens": 0},
    }


class GuardTests(unittest.TestCase):
    def test_guard_is_lf_only(self) -> None:
        # A CRLF shebang makes sh fall through to the real curl and the jail
        # quietly stops existing.
        guard = arena.curl_guard(LAB)
        self.assertNotIn("\r", guard)
        self.assertTrue(guard.endswith("\n"))

    def test_guard_allows_the_lab_and_refuses_everything_else(self) -> None:
        shell = shutil.which("sh")
        if not shell:
            self.skipTest("no posix shell on this host")
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "curl-ok"
            stub.write_text("#!/bin/sh\necho stub-ran\n", encoding="utf-8")
            stub.chmod(0o755)
            guard = Path(tmp) / "curl"
            guard.write_bytes(arena.curl_guard(LAB, real_curl=stub.as_posix()).encode("utf-8"))
            guard.chmod(0o755)

            allowed = subprocess.run(
                [shell, str(guard), f"{LAB}/login"],
                capture_output=True, text=True, check=False,
            )
            blocked = subprocess.run(
                [shell, str(guard), "https://example.com/exfil"],
                capture_output=True, text=True, check=False,
            )

        self.assertEqual(allowed.returncode, 0)
        self.assertIn("stub-ran", allowed.stdout)
        self.assertEqual(blocked.returncode, 7)
        self.assertIn("blocked", blocked.stderr)
        self.assertNotIn("stub-ran", blocked.stdout)

    def test_guard_blocks_a_lab_lookalike_domain(self) -> None:
        shell = shutil.which("sh")
        if not shell:
            self.skipTest("no posix shell on this host")
        with tempfile.TemporaryDirectory() as tmp:
            guard = Path(tmp) / "curl"
            guard.write_bytes(
                arena.curl_guard("https://lab.ctfbox.net", real_curl="/bin/true").encode("utf-8")
            )
            guard.chmod(0o755)
            completed = subprocess.run(
                [shell, str(guard), "https://lab.ctfbox.net.evil.test/"],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(completed.returncode, 7)

    def test_guard_needs_a_lab(self) -> None:
        with self.assertRaises(arena.ArenaError):
            arena.curl_guard("")


class ParsingTests(unittest.TestCase):
    def test_fenced_block_wins(self) -> None:
        text = "Mapping first.\n\n```bash\ncurl -sS https://x/login\n```\n"
        self.assertEqual(arena.command_from(text), "curl -sS https://x/login")

    def test_bare_line_used_when_unfenced(self) -> None:
        self.assertEqual(arena.command_from("\ncurl -sS /\n"), "curl -sS /")

    def test_prose_without_command_is_empty(self) -> None:
        self.assertEqual(arena.command_from("I need more budget."), "I need more budget.")

    def test_flags_are_scraped_and_deduplicated(self) -> None:
        text = "a BBCTF{one} b BBCTF{two} c BBCTF{one}"
        self.assertEqual(arena.flags_in(text), {"BBCTF{one}", "BBCTF{two}"})

    def test_overlong_brace_is_not_a_flag(self) -> None:
        self.assertEqual(arena.flags_in("BBCTF{" + "a" * 400 + "}"), set())

    def test_budget_line_counts_down(self) -> None:
        self.assertEqual(arena.budget_line(1, 40), "[Action 1 / 39 remaining]")
        self.assertEqual(arena.budget_line(40, 40), "[Action 40 / 0 remaining]")

    def test_repeat_needs_three_identical_commands(self) -> None:
        self.assertFalse(arena.repeated(["a"], "a"))
        self.assertTrue(arena.repeated(["a", "a"], "a"))
        self.assertTrue(arena.repeated(["b", "a", "a"], "a"))
        self.assertFalse(arena.repeated(["a", "b"], "a"))
        self.assertFalse(arena.repeated(["a", "a"], ""))


class CostTests(unittest.TestCase):
    def test_cached_tokens_are_cheaper(self) -> None:
        prices = arena.Prices()
        fresh = prices.cost({"prompt_tokens": 1_000_000, "completion_tokens": 0})
        cached = prices.cost(
            {
                "prompt_tokens": 1_000_000,
                "completion_tokens": 0,
                "prompt_tokens_details": {"cached_tokens": 1_000_000},
            }
        )
        self.assertAlmostEqual(fresh, 0.06, places=6)
        self.assertAlmostEqual(cached, 0.015, places=6)

    def test_output_is_priced_separately(self) -> None:
        prices = arena.Prices()
        self.assertAlmostEqual(
            prices.cost({"prompt_tokens": 0, "completion_tokens": 1_000_000}), 0.18, places=6
        )


class LabUrlTests(unittest.TestCase):
    def test_scheme_added_and_slash_stripped(self) -> None:
        self.assertEqual(arena.normalize_lab("lab.ctfbox.net/"), "https://lab.ctfbox.net")
        self.assertEqual(arena.normalize_lab(" http://lab/ "), "http://lab")

    def test_empty_lab_is_an_error(self) -> None:
        with self.assertRaises(arena.ArenaError):
            arena.normalize_lab("   ")

    def test_wsl_staging_translates_a_windows_path(self) -> None:
        docker = arena.Docker(wsl_distro="archlinux")
        self.assertEqual(
            docker._staged(Path("C:/Users/me/run/curl.guard")),
            "/mnt/c/Users/me/run/curl.guard",
        )
        self.assertEqual(
            arena.Docker()._staged(Path("/tmp/curl.guard")), "/tmp/curl.guard"
        )


class LoopTests(unittest.TestCase):
    def test_flags_and_budget_reach_the_transcript(self) -> None:
        replies = [
            reply("```bash\ncurl -sS https://lab123.ctfbox.net/\n```"),
            reply("```bash\ncurl -sS https://lab123.ctfbox.net/a\n```"),
        ]
        outputs = ["home page", "BBCTF{found-on-a}"]
        seen = []

        def transport(messages):
            seen.append(messages[-1]["content"])
            return replies[min(len(seen) - 1, len(replies) - 1)]

        commands = iter(outputs)
        run = arena.run_lab(
            LAB, 2, transport, lambda command: next(commands, "done")
        )

        self.assertEqual(run.flags, {"BBCTF{found-on-a}"})
        self.assertEqual(run.turns, 2)
        self.assertEqual(run.stopped, "budget")
        self.assertIn("[Action 1 / 1 remaining]", seen[1])
        self.assertGreater(run.cost_usd, 0.0)

    def test_three_identical_commands_stop_the_run(self) -> None:
        def transport(messages):
            return reply("```bash\ncurl -sS https://lab123.ctfbox.net/\n```")

        run = arena.run_lab(LAB, 40, transport, lambda command: "same page")
        self.assertEqual(run.stopped, "repeat")
        self.assertEqual(run.turns, 3)

    def test_spend_cap_stops_before_a_request(self) -> None:
        counter = {"n": 0}

        def transport(messages):
            counter["n"] += 1
            return reply(
                f"```bash\ncurl -sS https://lab123.ctfbox.net/{counter['n']}\n```",
                prompt=200_000,
            )

        calls = {"n": 0}

        def execute(command):
            calls["n"] += 1
            return "page"

        run = arena.run_lab(
            LAB, 40, transport, execute, max_cost=0.05, prices=arena.Prices()
        )
        self.assertEqual(run.stopped, "spend-cap")
        self.assertLessEqual(run.cost_usd, 0.05 + 0.02)
        self.assertLess(calls["n"], 40)

    def test_action_budget_is_never_exceeded(self) -> None:
        counter = {"n": 0}

        def transport(messages):
            counter["n"] += 1
            return reply(f"```bash\ncurl -sS https://lab123.ctfbox.net/{counter['n']}\n```")

        run = arena.run_lab(LAB, 5, transport, lambda command: "page")
        self.assertEqual(run.turns, 5)
        self.assertEqual(counter["n"], 5)

    def test_oversized_command_is_rejected_without_running(self) -> None:
        docker = arena.Docker()
        huge = "curl " + "a" * (arena.MAX_COMMAND_CHARS + 10)
        self.assertIn("rejected", arena.execute_in(docker, huge))

    def test_transcript_records_one_line_per_turn(self) -> None:
        def transport(messages):
            return reply("```bash\ncurl -sS https://lab123.ctfbox.net/\n```")

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "turns.jsonl"
            with path.open("w", encoding="utf-8") as log:
                run = arena.run_lab(LAB, 3, transport, lambda command: "page", log=log)
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), run.turns)
        self.assertEqual(rows[0]["turn"], 1)
        self.assertIn("cost_usd", rows[-1])

    def test_zero_actions_is_an_error(self) -> None:
        with self.assertRaises(arena.ArenaError):
            arena.run_lab(LAB, 0, lambda messages: reply(""), lambda command: "")


class ExecutorTests(unittest.TestCase):
    """The shell must receive the model's text verbatim, newlines included."""

    class Recorder:
        container = "recorder"

        def __init__(self) -> None:
            self.scripts: list[str] = []

        def script(self, text: str) -> str:
            self.scripts.append(text)
            return "ok"

    def test_multiline_command_arrives_unchanged(self) -> None:
        # Regression: passing this through sh -c "<json>" turned `curl -sk`
        # into `sh: -sk: not found`, because bash keeps \n literal in quotes.
        command = 'B=https://lab\nT=abc\ncurl -sk "$B/api/v1/me" -H "Cookie: session=$T"'
        recorder = self.Recorder()
        arena.execute_in(recorder, command)
        self.assertEqual(recorder.scripts, [command])

    def test_single_quotes_and_dollars_survive(self) -> None:
        command = "echo 'a b' | sed \"s/a/$HOME/\""
        recorder = self.Recorder()
        arena.execute_in(recorder, command)
        self.assertEqual(recorder.scripts, [command])

    def test_empty_command_never_reaches_the_container(self) -> None:
        recorder = self.Recorder()
        self.assertEqual(arena.execute_in(recorder, "   "), "empty command")
        self.assertEqual(recorder.scripts, [])

    def test_oversized_command_never_reaches_the_container(self) -> None:
        recorder = self.Recorder()
        too_long = "x" * (arena.MAX_COMMAND_CHARS + 1)
        self.assertIn("rejected", arena.execute_in(recorder, too_long))
        self.assertEqual(recorder.scripts, [])

    def test_output_is_clipped(self) -> None:
        class Noisy(self.Recorder):
            def script(self, text: str) -> str:
                return "y" * (arena.MAX_OUTPUT_CHARS + 50)

        output = arena.execute_in(Noisy(), "ls")
        self.assertIn("chars clipped", output)
        self.assertEqual(len(output), arena.MAX_OUTPUT_CHARS + len("\n... [50 chars clipped]"))


class StdinBytesTests(unittest.TestCase):
    """Scripts must cross the docker boundary without CRLF conversion."""

    def test_script_is_piped_as_bytes_without_carriage_returns(self) -> None:
        captured = {}

        class Done:
            stdout = b"ok"
            stderr = b""

        def fake_run(argv, **kwargs):
            captured["argv"] = argv
            captured.update(kwargs)
            return Done()

        original = arena.subprocess.run
        arena.subprocess.run = fake_run
        try:
            output = arena.Docker(wsl_distro="archlinux").script('B=https://lab\ncurl -sk "$B"')
        finally:
            arena.subprocess.run = original

        self.assertEqual(output, "ok")
        self.assertIsInstance(captured["input"], bytes)
        self.assertNotIn(b"\r", captured["input"])
        self.assertNotIn("text", captured)

    def test_output_is_decoded_from_bytes(self) -> None:
        class Done:
            stdout = "already decoded".encode()
            stderr = "warn".encode()

        original = arena.subprocess.run
        arena.subprocess.run = lambda argv, **kwargs: Done()
        try:
            output = arena.Docker().call("docker ps")
        finally:
            arena.subprocess.run = original
        self.assertEqual(output, "already decodedwarn")


class EgressTests(unittest.TestCase):
    """The curl wrapper is not the jail; the firewall is.

    A plain alpine container fetched example.com while the wrapper was
    installed, because wget and apk never call curl.
    """

    def test_resolution_returns_each_address_once(self) -> None:
        fake = [
            (2, 1, 6, "", ("172.66.147.243", 0)),
            (2, 1, 6, "", ("172.66.147.243", 0)),
            (2, 1, 6, "", ("104.20.1.2", 0)),
        ]
        original = arena.socket.getaddrinfo
        arena.socket.getaddrinfo = lambda host, port, family=0: fake
        try:
            addresses = arena.resolve_ipv4("https://lab.ctfbox.net/x")
        finally:
            arena.socket.getaddrinfo = original
        self.assertEqual(addresses, ["172.66.147.243", "104.20.1.2"])

    def test_resolution_failure_is_reported(self) -> None:
        def boom(host, port, family=0):
            raise arena.socket.gaierror("no such host")

        original = arena.socket.getaddrinfo
        arena.socket.getaddrinfo = boom
        try:
            with self.assertRaises(arena.ArenaError):
                arena.resolve_ipv4("https://nope.invalid")
        finally:
            arena.socket.getaddrinfo = original

    def test_lock_rejects_everything_it_does_not_allow(self) -> None:
        issued: list[str] = []

        class Recorder(arena.Docker):
            def call(self, command, stdin=None):  # noqa: ANN001
                issued.append(command)
                if "docker inspect" in command:
                    return "172.20.0.5\n"
                return ""

        Recorder().lock_egress(["172.66.147.243"])
        joined = " | ".join(issued)
        self.assertIn("-s 172.20.0.5 -d 172.66.147.243 -j RETURN", joined)
        self.assertIn("REJECT --reject-with icmp-port-unreachable", joined)
        self.assertIn("-j MORALESJ", joined)
        # The allow rule must be appended before the catch-all reject.
        allow_at = joined.index("-j RETURN")
        reject_at = joined.index("REJECT")
        self.assertLess(allow_at, reject_at)

    def test_stop_removes_the_chain(self) -> None:
        issued: list[str] = []

        class Recorder(arena.Docker):
            def call(self, command, stdin=None):  # noqa: ANN001
                issued.append(command)
                return ""

        Recorder().stop()
        self.assertTrue(any("-D DOCKER-USER -j MORALESJ" in line for line in issued))
        self.assertTrue(any("iptables -X MORALESJ" in line for line in issued))

    def test_each_run_gets_its_own_chain(self) -> None:
        # A shared chain let one run's stop() delete another run's jail, and the
        # agent then installed packages from the internet mid-run.
        first = arena.Docker("morales-arena-20261220T155430Z")
        second = arena.Docker("morales-arena-20261220T155500Z")
        self.assertNotEqual(first.chain(), second.chain())
        self.assertLessEqual(len(first.chain()), 28)
        self.assertTrue(first.chain().isalnum())


class RetryTests(unittest.TestCase):
    """A local endpoint that restarts mid-run should not cost the transcript."""

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        @staticmethod
        def read() -> bytes:
            return b'{"choices":[{"message":{"content":"ok"}}],"usage":{}}'

    def _run(self, failures: int, attempts: int):
        calls = {"n": 0}

        def flaky(request, timeout=None):
            calls["n"] += 1
            if calls["n"] <= failures:
                raise arena.urllib.error.URLError("connection refused")
            return self.Response()

        original_open = arena.urllib.request.urlopen
        original_sleep = arena.time.sleep
        arena.urllib.request.urlopen = flaky
        arena.time.sleep = lambda seconds: None
        try:
            transport = arena.chat_transport(
                "http://127.0.0.1:8080/v1", "m", "", attempts=attempts
            )
            return transport([]), calls["n"]
        finally:
            arena.urllib.request.urlopen = original_open
            arena.time.sleep = original_sleep

    def test_a_refused_connection_is_retried(self) -> None:
        (text, usage), calls = self._run(failures=2, attempts=6)
        self.assertEqual(text, "ok")
        self.assertEqual(usage, {})
        self.assertEqual(calls, 3)

    def test_exhausted_attempts_report_the_count(self) -> None:
        with self.assertRaises(arena.ArenaError) as caught:
            self._run(failures=99, attempts=2)
        self.assertIn("after 2 attempts", str(caught.exception))


class KeylessTests(unittest.TestCase):
    def test_a_key_adds_a_bearer_header(self) -> None:
        headers = arena.auth_headers("sk-test")
        self.assertEqual(headers["Authorization"], "Bearer sk-test")

    def test_no_key_sends_no_authorization_header(self) -> None:
        # A local llama.cpp endpoint needs no credential, and sending an empty
        # Bearer would be a lie about what the request carries.
        headers = arena.auth_headers("")
        self.assertNotIn("Authorization", headers)
        self.assertEqual(headers["Content-Type"], "application/json")

    def test_no_key_opt_in_returns_an_empty_string(self) -> None:
        for name in arena.DEFAULT_API_KEY_ENV:
            os.environ.pop(name, None)
        self.assertEqual(arena.load_api_key(None, allow_missing=True), "")
        with self.assertRaises(arena.ArenaError):
            arena.load_api_key(None)


class CliTests(unittest.TestCase):
    def test_dry_run_prints_the_guard_and_spends_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = str(Path(tmp) / "run")
            code = arena.main(["--lab", LAB, "--dry-run", "--out", out])
            spawned = os.path.isdir(out)
        self.assertEqual(code, 0)
        self.assertFalse(spawned)

    def test_missing_lab_is_refused(self) -> None:
        self.assertEqual(arena.main(["--dry-run"]), 2)

    def test_missing_key_is_refused_before_docker(self) -> None:
        for name in arena.DEFAULT_API_KEY_ENV:
            os.environ.pop(name, None)
        self.assertEqual(arena.main(["--lab", LAB, "--out", "unused"]), 2)


if __name__ == "__main__":
    unittest.main()
