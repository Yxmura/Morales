"""Scope blocks are pure decisions, testable without a sandbox."""

import tempfile
import unittest
from pathlib import Path

from pi_harness.scope_guard import BLOCKED_OBSERVATION, check_read, check_url


class UrlTests(unittest.TestCase):
    def test_metadata_is_blocked_even_in_an_empty_allowlist(self) -> None:
        decision = check_url("http://169.254.169.254/latest/meta-data/", set())
        self.assertFalse(decision.allowed)
        self.assertIn("metadata", decision.reason)
        self.assertTrue(decision.observation.startswith(BLOCKED_OBSERVATION))

    def test_metadata_hostname_is_blocked(self) -> None:
        self.assertFalse(check_url("http://metadata.google.internal/").allowed)

    def test_loopback_is_allowed_and_public_is_denied_by_default(self) -> None:
        self.assertTrue(check_url("http://127.0.0.1:8080/admin").allowed)
        self.assertTrue(check_url("http://localhost:8080/").allowed)
        self.assertFalse(check_url("https://example.test/").allowed)

    def test_allowlisted_target_passes_and_others_do_not(self) -> None:
        self.assertTrue(check_url("https://app.test/login", {"app.test"}).allowed)
        self.assertFalse(check_url("https://elsewhere.test/", {"app.test"}).allowed)

    def test_non_http_schemes_are_blocked(self) -> None:
        for url in ("file:///etc/passwd", "gopher://app.test/", "ftp://app.test/"):
            self.assertFalse(check_url(url, {"app.test"}).allowed, url)

    def test_credentials_and_literal_non_loopback_ips_are_blocked(self) -> None:
        self.assertFalse(check_url("http://user:pass@127.0.0.1/").allowed)
        self.assertFalse(check_url("http://240.0.0.1/", {"240.0.0.1"}).allowed)
        self.assertFalse(check_url("http://10.0.0.5/", {"10.0.0.5"}).allowed)

    def test_link_local_and_unspecified_are_blocked(self) -> None:
        self.assertFalse(check_url("http://169.254.1.1/", {"169.254.1.1"}).allowed)
        self.assertFalse(check_url("http://0.0.0.0/", {"0.0.0.0"}).allowed)


class ReadTests(unittest.TestCase):
    def test_workspace_reads_are_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            target = workspace / "src" / "app.c"
            target.parent.mkdir()
            target.write_text("int main(void) { return 0; }")
            self.assertTrue(check_read(target, workspace).allowed)

    def test_env_outside_the_workspace_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "work"
            workspace.mkdir()
            secret = Path(tmp) / ".env"
            secret.write_text("TOKEN=x")
            self.assertFalse(check_read(secret, workspace).allowed)

    def test_traversal_out_of_the_workspace_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "work"
            workspace.mkdir()
            outside = Path(tmp) / "notes.txt"
            outside.write_text("x")
            self.assertFalse(check_read(workspace / ".." / "notes.txt", workspace).allowed)


if __name__ == "__main__":
    unittest.main()
