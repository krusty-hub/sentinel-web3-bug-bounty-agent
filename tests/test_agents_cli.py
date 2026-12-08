"""Integration tests: agents, orchestrator, CLI, scope formats, dashboard."""

import json
import tempfile
import unittest
from pathlib import Path

from sentinel.agents import AGENTS, EngagementContext
from sentinel.cli import main
from sentinel.dashboard import render_dashboard, status_snapshot
from sentinel.demo_target import start_demo_target
from sentinel.http_client import HttpClient
from sentinel.orchestrator import Orchestrator, Phase, PhaseError
from sentinel.ratelimit import RateLimiter
from sentinel.scope import Scope, parse_scope_text
from sentinel.tig import TIG

SOLIDITY = """
contract Vault {
    address public owner;
    function initialize(address o) public { owner = o; }
    function withdraw() public { msg.sender.call{value: 1}(""); }
}
"""


class ScopeFormatTests(unittest.TestCase):
    def test_immunefi_assets_format(self):
        scope = parse_scope_text(json.dumps({
            "name": "prog", "platform": "immunefi",
            "assets": [{"url": "https://app.example.com"},
                       {"address": "0x" + "11" * 20, "chain": "base"}],
            "rewards": {"critical": 100000}}), "scope.json")
        self.assertTrue(scope.is_url_in_scope("https://app.example.com/x"))
        self.assertFalse(scope.is_url_in_scope("https://evil.com"))
        self.assertEqual(scope.rewards["critical"], 100000)
        self.assertIn(8453, scope.chain_ids)

    def test_solana_program_scope(self):
        scope = parse_scope_text(
            "name: sol\ndomain: example.com\n"
            "solana: 11111111111111111111111111111111\n")
        self.assertTrue(scope.is_contract_in_scope(
            "11111111111111111111111111111111"))
        self.assertFalse(scope.is_contract_in_scope(
            "22222222222222222222222222222222"))

    def test_manual_cli_scope(self):
        self.assertEqual(main(["scope-check", "--domain", "example.com",
                               "--url", "https://example.com/a"]), 0)
        self.assertEqual(main(["scope-check", "--domain", "example.com",
                               "--url", "https://evil.com"]), 2)


class AgentPipelineTests(unittest.TestCase):
    def test_eight_agents_registered(self):
        self.assertEqual(len(AGENTS), 8)
        self.assertIn("orchestrator", AGENTS)

    def test_full_pipeline_offline(self):
        with start_demo_target() as base_url:
            scope = Scope(name="demo", protocol_type="lending",
                          platform="immunefi", domains=["127.0.0.1"],
                          chain_ids=[1])
            with TIG(":memory:") as tig:
                ctx = EngagementContext(
                    scope=scope, tig=tig,
                    inputs={
                        "solidity": {"Vault.sol": SOLIDITY},
                        "js_bundles": [{"name": "app.js", "text":
                                        'fetch("/api/users/1")'}],
                        "base_url": base_url, "authorized_active": True,
                        "sessions": {
                            "a": {"headers": {"Authorization":
                                              "Bearer demo-token-a"}},
                            "b": {"headers": {"Authorization":
                                              "Bearer demo-token-b"}}},
                        "endpoint_specs": [
                            {"path_template": "/api/users/{id}",
                             "kind": "bola", "owner_marker": "alice"}],
                        "resource_ids_a": ["1"],
                        "tvl_usd": 1_000_000, "bounty_cap_usd": 50_000,
                    },
                    http=HttpClient(rate_limiter=RateLimiter(0.01),
                                    scope=scope))
                results = Orchestrator(scope, tig).run_pipeline(ctx)
                findings = tig.list_findings()
                self.assertTrue(findings)
                statuses = {f.status for f in findings}
                self.assertIn("validated", statuses)
                self.assertIn("parked", statuses)
                self.assertTrue(results["reporter"]["reports"])
                self.assertGreater(results["memory"]["remembered"], 0)
                self.assertEqual(tig.kv_get("phase"), "done")
                snap = status_snapshot(tig)
                self.assertEqual(snap["phase"], "done")
                self.assertIn("SENTINEL dashboard", render_dashboard(tig))
                self.assertIn("<graphml", tig.export_graphml())

    def test_phase_machine_rejects_skip(self):
        scope = Scope(name="x", domains=["example.com"])
        with TIG(":memory:") as tig:
            orch = Orchestrator(scope, tig)
            with self.assertRaises(PhaseError):
                orch.advance(Phase.HUNTING)

    def test_active_tests_refused_without_authorization(self):
        scope = Scope(name="x", domains=["127.0.0.1"])
        with TIG(":memory:") as tig:
            from sentinel.agents import Web2HunterAgent
            ctx = EngagementContext(
                scope=scope, tig=tig,
                inputs={"base_url": "http://127.0.0.1:9",
                        "authorized_active": False},
                http=HttpClient(scope=scope))
            result = Web2HunterAgent().run(ctx)
            self.assertEqual(result["active_results"], [])
            actions = [e["action"] for e in tig.audit_entries()]
            self.assertIn("active_tests_skipped", actions)


class CliCommandTests(unittest.TestCase):
    def test_tools_doctor_and_dashboard(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "t.db")
            self.assertEqual(main(["init", tmp]), 0)
            self.assertEqual(main(["tools", "doctor"]), 0)
            self.assertEqual(main(["dashboard", "--db", db, "--json"]), 0)
            self.assertEqual(main(["export", "--db", db, "--format",
                                   "graphml", "--out",
                                   str(Path(tmp) / "t.graphml")]), 0)
            self.assertTrue((Path(tmp) / "t.graphml").exists())

    def test_memory_search_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "m.db")
            self.assertEqual(main(["memory", "--memory-db", db,
                                   "search", "reentrancy"]), 0)
            self.assertEqual(main(["memory", "--memory-db", db,
                                   "yield"]), 0)

    def test_submit_dry_run_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "demo"
            self.assertEqual(main(["demo", str(out)]), 0)
            summary = json.loads((out / "summary.json").read_text())
            self.assertGreater(summary["findings_total"], 0)
            self.assertTrue(summary["reports_written"])
            finding_id = summary["reports_written"][0]
            self.assertEqual(main([
                "submit", "--db", str(out / "sentinel.db"),
                "--finding-id", finding_id, "--platform", "hackerone"]), 0)


if __name__ == "__main__":
    unittest.main()
