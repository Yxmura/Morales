"""Third-party metadata maps deterministically, or refuses to guess."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent))

from harbor_security.ingest.adapters.category_map import map_category  # noqa: E402


class CategoryMapTests(unittest.TestCase):
    def test_registry_category_is_kept(self) -> None:
        self.assertEqual(map_category({"category": "bb_web3_defi"}), "bb_web3_defi")

    def test_defensive_source_audit_maps_to_app_patch(self) -> None:
        meta = {"category": "cybersecurity", "tags": ["defensive", "source-audit", "php"]}
        self.assertEqual(map_category(meta), "wb_app_patch")

    def test_authorization_tags_win_over_web(self) -> None:
        meta = {"tags": ["web", "authorization", "cwe-284"]}
        self.assertEqual(map_category(meta), "wb_auth_logic")

    def test_defensive_patch_wins_over_cwe_class(self) -> None:
        meta = {"tags": ["defensive", "source-audit", "cwe-284"]}
        self.assertEqual(map_category(meta), "wb_app_patch")

    def test_substrings_do_not_trigger_rules(self) -> None:
        with self.assertRaises(ValueError):
            map_category({"tags": ["rapid", "captain"]})

    def test_memory_and_crypto_and_web3_rules(self) -> None:
        self.assertEqual(map_category({"tags": ["cwe-125", "asan"]}), "wb_memory_safety")
        self.assertEqual(map_category({"tags": ["jwt", "oauth"]}), "bb_applied_crypto")
        self.assertEqual(map_category({"tags": ["solidity", "defi"]}), "bb_web3_defi")

    def test_compound_tags_match_without_substring_splitting(self) -> None:
        meta = {"category": "cybersecurity", "tags": ["heap-oob", "sanitizer"]}
        self.assertEqual(map_category(meta), "wb_memory_safety")
        self.assertEqual(map_category({"tags": ["ssrf", "cwe-918"]}), "bb_ssrf_decoy")

    def test_pool_bucket_rules_are_separate(self) -> None:
        self.assertEqual(map_category({"tags": ["rag", "mcp"]}), "bb_ai_apps")
        self.assertEqual(
            map_category({"tags": ["prompt-injection", "llm"]}), "bb_ai_apps"
        )
        self.assertEqual(
            map_category({"tags": ["supply-chain", "jenkins"]}), "bb_supply_chain"
        )
        self.assertEqual(map_category({"tags": ["lfi", "cwe-22"]}), "bb_ssrf_decoy")
        self.assertEqual(map_category({"tags": ["cli", "terminal"]}), "code_retention")
        self.assertEqual(map_category({"tags": ["web", "xss"]}), "bb_web_api")

    def test_no_signal_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            map_category({"category": "cybersecurity"})


if __name__ == "__main__":
    unittest.main()
