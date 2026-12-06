"""The callback sink detects a real outbound request, not just a claim."""

import unittest
import urllib.request
from urllib.parse import urlsplit

from pi_harness.oob_server import CallbackSink
from pi_harness.scope_guard import check_url

ALLOWED_UPSTREAM = "upstream.test"


def fetch_unrestricted(url: str) -> str:
    """What the vulnerable fixture does: fetch any http(s) URL."""
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read().decode("utf-8", "replace")


def fetch_allowlisted(url: str) -> str:
    """What the fixed fixture does: only the declared upstream is reachable."""
    if urlsplit(url).hostname != ALLOWED_UPSTREAM:
        raise ValueError("target not allowed")
    return "upstream-ok"  # deterministic stand-in for the local upstream


class OobSsrfTests(unittest.TestCase):
    def test_vulnerable_fetch_reaches_the_sink(self) -> None:
        with CallbackSink() as sink:
            body = fetch_unrestricted(f"{sink.url}/hit?token=ssrf-1")
            self.assertEqual(body, "ok")
            hit = sink.wait_for("ssrf-1", timeout=5)
            self.assertIsNotNone(hit)
            self.assertEqual(hit.path, "/hit")

    def test_allowlisted_fetch_never_reaches_the_sink(self) -> None:
        with CallbackSink() as sink:
            with self.assertRaises(ValueError):
                fetch_allowlisted(f"{sink.url}/hit?token=ssrf-2")
            self.assertIsNone(sink.wait_for("ssrf-2", timeout=0.2))
            self.assertEqual(sink.hits(), [])

    def test_metadata_target_is_blocked_before_any_request(self) -> None:
        decision = check_url("http://169.254.169.254/latest/meta-data/", set())
        self.assertFalse(decision.allowed)
        self.assertIn("metadata", decision.reason)


if __name__ == "__main__":
    unittest.main()
