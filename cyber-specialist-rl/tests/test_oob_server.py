"""The callback sink must bind loopback only and prove a nonce hit."""

import unittest
import urllib.request

from pi_harness.oob_server import CallbackSink


class CallbackTests(unittest.TestCase):
    def test_hit_for_a_nonce_is_recorded(self) -> None:
        with CallbackSink() as sink:
            self.assertIn("127.0.0.1", sink.url)
            with urllib.request.urlopen(f"{sink.url}/cb?token=abc123", timeout=5) as response:
                self.assertEqual(response.read(), b"ok")
            hit = sink.wait_for("abc123", timeout=5)
            self.assertIsNotNone(hit)
            self.assertEqual(hit.path, "/cb")
            self.assertEqual(hit.method, "GET")

    def test_unknown_nonce_times_out(self) -> None:
        with CallbackSink() as sink:
            self.assertIsNone(sink.wait_for("never", timeout=0.2))

    def test_non_loopback_bind_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            CallbackSink(host="0.0.0.0")

    def test_empty_token_is_rejected(self) -> None:
        with CallbackSink() as sink:
            with self.assertRaises(ValueError):
                sink.wait_for("", timeout=0.1)


if __name__ == "__main__":
    unittest.main()
