"""Tests for memory, knowledge, submission, plugins, MCP, egress proxy."""

import base64
import http.client
import http.server
import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from sentinel.egress_proxy import ScopeEgressProxy
from sentinel.knowledge import (
    EIP_SUMMARIES,
    EXPLOIT_PATTERNS,
    OWASP_SC_TOP10,
    PROTOCOL_PATTERNS,
    knowledge_pack_text,
    search_knowledge,
)
from sentinel.mcp import MCPClient, MCPError, MCPServer, load_mcp_config
from sentinel.memory_store import (
    HashingEmbedder,
    MemoryStore,
    TfidfEmbedder,
    cosine_similarity,
)
from sentinel.plugins import DetectorPlugin, PluginRegistry
from sentinel.scope import Scope
from sentinel.submission import (
    HackerOneAdapter,
    HackenProofAdapter,
    ImmunefiAdapter,
    fix_suggestions,
    get_adapter,
    triager_simulation,
)
from sentinel.tig import TIG

SRC_DIR = Path(__file__).resolve().parents[1] / "src"

FINDING = {
    "title": "Oracle price manipulation drains lending market",
    "severity": "critical",
    "cwe": "CWE-840",
    "component": "LendingPool.sol:borrow",
    "root_cause": "Spot AMM price used as collateral oracle without "
                  "staleness or deviation checks",
    "description": "Borrow limits derive from a manipulable spot price.",
    "impact": "Attacker drains 500000 USD of borrowed funds.",
    "remediation": "Use Chainlink with staleness checks.",
    "confidence": 0.9,
    "poc_steps": ["Fork mainnet", "Flash loan and move the pool price",
                  "Borrow against inflated collateral"],
    "poc_evidence": "forge test --match-test testOracleDrain passes",
    "vuln_class": "oracle-manipulation",
    "platform": "immunefi",
}

GOOD_REPORT = """# Oracle price manipulation drains lending market

| Field | Value |
| --- | --- |
| Severity | Critical |
| CWE | CWE-840 |

## Summary

Borrow limits derive from a manipulable spot AMM price, so a flash loan
moves the price and the attacker borrows against inflated collateral.

## Vulnerability Details

**Root cause:** Spot AMM price used as collateral oracle without
staleness or deviation checks in LendingPool.borrow.

## Impact

Attacker drains 500000 USD of borrowed funds in one transaction,
leaving the market insolvent for all depositors.

## Proof of Concept

1. Fork mainnet at the pinned block.
2. Flash loan and move the pool price.
3. Borrow against inflated collateral and repay the loan.

forge test --match-test testOracleDrain passes with profit logged.

## Recommended Mitigation

Use Chainlink with staleness and deviation checks, never spot reserves.
"""


class TestEmbedders(unittest.TestCase):
    def test_hashing_embedder_normalised_and_deterministic(self):
        embedder = HashingEmbedder(dim=256)
        first = embedder.embed("reentrancy withdraw balance")
        second = embedder.embed("reentrancy withdraw balance")
        self.assertEqual(len(first), 256)
        self.assertEqual(first, second)
        self.assertAlmostEqual(cosine_similarity(first, first), 1.0, places=6)

    def test_hashing_similar_text_scores_higher(self):
        embedder = HashingEmbedder()
        query = embedder.embed("oracle price manipulation flash loan")
        near = embedder.embed("flash loan oracle manipulation of price")
        far = embedder.embed("nft royalty marketplace settlement split")
        self.assertGreater(cosine_similarity(query, near),
                           cosine_similarity(query, far))

    def test_tfidf_fit_and_transform(self):
        embedder = TfidfEmbedder()
        vectors = embedder.fit_transform([
            "reentrancy withdraw balance drain",
            "oracle price manipulation borrow",
            "reentrancy guard withdraw protection",
        ])
        self.assertEqual(len(vectors), 3)
        query = embedder.transform("reentrancy withdraw")
        self.assertGreater(cosine_similarity(query, vectors[0]),
                           cosine_similarity(query, vectors[1]))
        with self.assertRaises(ValueError):
            TfidfEmbedder().transform("not fitted")


class TestMemoryStore(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore(":memory:")
        self.addCleanup(self.store.close)
        self.store.remember_finding(
            FINDING, protocol_type="lending", outcome="paid",
            bounty_usd=25000)
        self.store.remember_finding(
            {"title": "Bridge validator signature bypass",
             "root_cause": "Single relayer key can mint wrapped assets",
             "vuln_class": "bridge-validator", "severity": "critical",
             "platform": "hackenproof"},
            protocol_type="bridge", outcome="paid", bounty_usd=50000)
        self.store.remember_finding(
            {"title": "NFT royalty bypass",
             "root_cause": "Marketplace settlement skips royalty split",
             "vuln_class": "logic-error", "severity": "medium",
             "platform": "immunefi"},
            protocol_type="nft", outcome="duplicate", bounty_usd=0)

    def test_search_similar_ranked_with_scores(self):
        results = self.store.search_similar(
            "spot price oracle manipulation borrow collateral", k=2)
        self.assertTrue(results)
        self.assertEqual(results[0]["vuln_class"], "oracle-manipulation")
        self.assertIn("score", results[0])
        self.assertGreaterEqual(results[0]["score"], results[-1]["score"])

    def test_dedupe_check_flags_near_identical(self):
        matches = self.store.dedupe_check(dict(FINDING))
        self.assertTrue(matches)
        self.assertTrue(matches[0]["likely_duplicate"])
        self.assertGreater(matches[0]["similarity"], 0.9)
        empty = MemoryStore(":memory:")
        self.addCleanup(empty.close)
        self.assertEqual(empty.dedupe_check(dict(FINDING)), [])

    def test_cross_protocol_hypotheses_transfer(self):
        sheet = {"features": ["validator signatures", "mint wrapped assets",
                              "relayer"],
                 "components": ["BridgeGateway", "WrappedToken"]}
        hypotheses = self.store.cross_protocol_hypotheses("dex", sheet)
        self.assertTrue(hypotheses)
        top = hypotheses[0]
        self.assertEqual(top["source_protocol_type"], "bridge")
        self.assertEqual(top["target_protocol_type"], "dex")
        self.assertTrue(top["checks"])

    def test_fingerprints_feed_transfer(self):
        self.store.record_fingerprint("staking", {
            "title": "Reward index gaming on deposit timing",
            "vuln_class": "logic-error",
            "keywords": ["reward index", "deposit", "withdraw timing"],
            "checks": ["Trace reward per token updates"],
        })
        fingerprints = self.store.list_fingerprints("staking")
        self.assertEqual(len(fingerprints), 1)
        self.assertEqual(fingerprints[0]["pattern"]["vuln_class"],
                         "logic-error")
        hypotheses = self.store.cross_protocol_hypotheses(
            "lending", {"features": ["reward index", "deposit timing"]})
        titles = [h["title"] for h in hypotheses]
        self.assertTrue(any("Reward index" in t for t in titles))

    def test_false_positives(self):
        self.assertFalse(self.store.is_false_positive(
            "secrets", "hardcoded api key in bundle"))
        self.store.record_false_positive(
            "secrets", "hardcoded api key in bundle",
            reason="public publishable key")
        self.assertTrue(self.store.is_false_positive(
            "secrets", "hardcoded api key found in bundle"))
        self.assertFalse(self.store.is_false_positive(
            "other-detector", "hardcoded api key in bundle"))

    def test_bounty_yield(self):
        report = self.store.bounty_yield()
        self.assertEqual(report["count"], 3)
        self.assertEqual(report["total_usd"], 75000)
        self.assertEqual(
            report["by_vuln_class"]["bridge-validator"]["total_usd"], 50000)
        self.assertEqual(
            report["by_platform"]["immunefi"]["count"], 2)
        self.assertEqual(
            report["by_platform"]["immunefi"]["avg_usd"], 12500)

    def test_export_json(self):
        payload = json.loads(self.store.export_json())
        self.assertEqual(len(payload["findings"]), 3)
        self.assertIn("bounty_yield", payload)
        self.assertNotIn("embedding", payload["findings"][0])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "memory.json"
            self.store.export_json(path)
            self.assertEqual(
                len(json.loads(path.read_text())["findings"]), 3)


class TestKnowledge(unittest.TestCase):
    def test_owasp_top10_shape(self):
        self.assertEqual(len(OWASP_SC_TOP10), 10)
        for entry in OWASP_SC_TOP10:
            self.assertTrue(entry["id"].startswith("SC"))
            self.assertTrue(entry["title"])
            self.assertTrue(entry["description"])
            self.assertTrue(entry["detector_hints"])

    def test_eip_summaries_cover_required(self):
        for number in (1967, 1822, 712, 2612, 4626, 4337, 4361, 1271):
            self.assertIn(f"EIP-{number}", EIP_SUMMARIES)
            self.assertTrue(EIP_SUMMARIES[f"EIP-{number}"]["security_notes"])

    def test_exploit_and_protocol_patterns(self):
        ids = {p["id"] for p in EXPLOIT_PATTERNS}
        for expected in ("reentrancy", "oracle-manipulation", "flash-loan",
                         "bridge-validator", "upgrade-takeover", "bola",
                         "jwt-confusion", "siwe-replay"):
            self.assertIn(expected, ids)
        for pattern in EXPLOIT_PATTERNS:
            self.assertTrue(pattern["root_cause"])
            self.assertTrue(pattern["checks"])
        for protocol in ("lending", "bridge", "dex", "staking", "nft"):
            self.assertTrue(PROTOCOL_PATTERNS[protocol]["hypotheses"])

    def test_search_knowledge_ranking(self):
        hits = search_knowledge("SIWE nonce replay login")
        self.assertTrue(hits)
        self.assertIn(hits[0]["id"], ("siwe-replay", "EIP-4361"))
        self.assertEqual(search_knowledge(""), [])

    def test_knowledge_pack_text(self):
        default_pack = knowledge_pack_text()
        self.assertIn("OWASP Smart Contract Top 10", default_pack)
        self.assertIn("Reentrancy", default_pack)
        eip_pack = knowledge_pack_text(["712", "lending"])
        self.assertIn("EIP-712", eip_pack)
        self.assertIn("Protocol pattern: lending", eip_pack)
        keyword_pack = knowledge_pack_text("jwt confusion")
        self.assertIn("JWT", keyword_pack)


class TestTriagerSimulation(unittest.TestCase):
    def test_good_report_has_no_errors(self):
        issues = triager_simulation(GOOD_REPORT, FINDING, "immunefi")
        errors = [i for i in issues if i["level"] == "error"]
        self.assertEqual(errors, [])

    def test_bad_report_flags_everything(self):
        bad = ("# Something bad\n\nAs an AI, it is important to note this "
               "vulnerability could potentially lead to severe "
               "consequences \u2014 maybe.\n")
        finding = {"title": "x", "severity": "critical", "cwe": "",
                   "confidence": 0.4}
        codes = {i["code"] for i in triager_simulation(bad, finding,
                                                       "hackerone")}
        self.assertIn("missing_section_poc", codes)
        self.assertIn("missing_section_impact", codes)
        self.assertIn("missing_poc", codes)
        self.assertIn("boilerplate", codes)
        self.assertIn("em_dash", codes)
        self.assertIn("severity_without_impact", codes)
        self.assertIn("low_confidence", codes)

    def test_severity_impact_mismatch_low(self):
        report = GOOD_REPORT.replace("Critical", "Low")
        finding = dict(FINDING, severity="low",
                       impact="Attacker can drain all funds, total loss.")
        codes = {i["code"] for i in triager_simulation(report, finding,
                                                       "immunefi")}
        self.assertIn("severity_impact_mismatch", codes)

    def test_fix_suggestions(self):
        suggestion = fix_suggestions("reentrancy")
        self.assertIn("balances[msg.sender] = 0", suggestion["solidity"])
        self.assertEqual(fix_suggestions("idor")["vuln_class"], "bola")
        unknown = fix_suggestions("quantum-entanglement")
        self.assertIn("No curated snippet", unknown["summary"])


class _CaptureTransport:
    def __init__(self, status=201, body=None):
        self.status = status
        self.body = body or {"id": "report-1"}
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers, body))
        return self.status, self.body


class TestSubmissionAdapters(unittest.TestCase):
    def test_dry_run_default_never_sends(self):
        transport = _CaptureTransport()
        adapter = HackerOneAdapter(env={}, transport=transport)
        result = adapter.submit(GOOD_REPORT, FINDING)
        self.assertEqual(result["status"], "dry_run")
        self.assertEqual(transport.calls, [])
        self.assertEqual(result["request_preview"]["method"], "POST")

    def test_refuses_without_human_approval(self):
        transport = _CaptureTransport()
        adapter = HackerOneAdapter(
            dry_run=False,
            env={"HACKERONE_USERNAME": "hunter",
                 "HACKERONE_API_TOKEN": "secret-token"},
            transport=transport)
        result = adapter.submit(GOOD_REPORT, FINDING, human_approved=False)
        self.assertEqual(result["status"], "refused")
        self.assertEqual(transport.calls, [])

    def test_refuses_without_credentials(self):
        adapter = HackenProofAdapter(dry_run=False, env={})
        result = adapter.submit(GOOD_REPORT, FINDING, human_approved=True)
        self.assertEqual(result["status"], "refused")
        self.assertIn("HACKENPROOF_API_KEY", result["reason"])

    def test_hackerone_payload_and_redaction(self):
        transport = _CaptureTransport()
        adapter = HackerOneAdapter(
            dry_run=False,
            env={"HACKERONE_USERNAME": "hunter",
                 "HACKERONE_API_TOKEN": "secret-token",
                 "HACKERONE_PROGRAM_HANDLE": "acme"},
            transport=transport)
        result = adapter.submit(GOOD_REPORT, FINDING, human_approved=True)
        self.assertEqual(result["status"], "submitted")
        method, url, headers, body = transport.calls[0]
        self.assertEqual(url, "https://api.hackerone.com/v1/hackers/reports")
        expected = "Basic " + base64.b64encode(
            b"hunter:secret-token").decode("ascii")
        self.assertEqual(headers["Authorization"], expected)
        self.assertEqual(body["data"]["type"], "report")
        self.assertEqual(
            body["data"]["attributes"]["severity_rating"], "critical")
        self.assertEqual(body["data"]["attributes"]["weakness_id"], 840)
        self.assertEqual(
            body["data"]["relationships"]["program"]["data"]["id"], "acme")
        preview_auth = result["request_preview"]["headers"]["Authorization"]
        self.assertNotIn("secret-token", preview_auth)
        self.assertIn("redacted", preview_auth)

    def test_hackenproof_bearer_payload(self):
        transport = _CaptureTransport(status=200)
        adapter = HackenProofAdapter(
            dry_run=False, env={"HACKENPROOF_API_KEY": "hp-key"},
            transport=transport)
        result = adapter.submit(GOOD_REPORT, FINDING, human_approved=True)
        self.assertEqual(result["status"], "submitted")
        _, _, headers, body = transport.calls[0]
        self.assertEqual(headers["Authorization"], "Bearer hp-key")
        self.assertEqual(body["severity"], "critical")
        self.assertEqual(body["poc_steps"], FINDING["poc_steps"])

    def test_immunefi_honest_when_unconfigured(self):
        transport = _CaptureTransport()
        adapter = ImmunefiAdapter(
            dry_run=False, env={"IMMUNEFI_API_KEY": "key"},
            transport=transport)
        result = adapter.submit(GOOD_REPORT, FINDING, human_approved=True)
        self.assertEqual(result["status"], "refused")
        self.assertIn("IMMUNEFI_API_URL", result["reason"])
        self.assertEqual(transport.calls, [])

    def test_immunefi_submits_when_configured(self):
        transport = _CaptureTransport(status=202)
        adapter = ImmunefiAdapter(
            dry_run=False,
            env={"IMMUNEFI_API_KEY": "key",
                 "IMMUNEFI_API_URL": "https://example.invalid/submit"},
            transport=transport)
        result = adapter.submit(GOOD_REPORT, FINDING, human_approved=True)
        self.assertEqual(result["status"], "submitted")
        self.assertEqual(transport.calls[0][1],
                         "https://example.invalid/submit")

    def test_transport_error_and_http_error(self):
        def boom(method, url, headers, body):
            raise ConnectionError("no route")

        adapter = HackenProofAdapter(
            dry_run=False, env={"HACKENPROOF_API_KEY": "k"},
            transport=boom)
        result = adapter.submit(GOOD_REPORT, FINDING, human_approved=True)
        self.assertEqual(result["status"], "error")
        adapter.transport = _CaptureTransport(status=422)
        result = adapter.submit(GOOD_REPORT, FINDING, human_approved=True)
        self.assertEqual(result["status"], "error")
        self.assertIn("422", result["reason"])

    def test_get_adapter(self):
        self.assertIsInstance(get_adapter("hackerone"), HackerOneAdapter)
        with self.assertRaises(ValueError):
            get_adapter("bugcrowd")


class _GoodPlugin(DetectorPlugin):
    name = "good"
    vuln_class = "reentrancy"

    def analyze(self, context):
        return [{"title": "found", "root_cause": "call before update"}]


class _BrokenPlugin(DetectorPlugin):
    name = "broken"
    vuln_class = "generic"

    def analyze(self, context):
        raise RuntimeError("detector exploded")


class TestPlugins(unittest.TestCase):
    def test_register_and_run_isolates_errors(self):
        registry = PluginRegistry()
        registry.register(_GoodPlugin)
        registry.register(_BrokenPlugin())
        registry.register(lambda ctx: [{"title": "fn finding"}],
                          name="fn", vuln_class="bola")
        self.assertEqual(len(registry), 3)
        self.assertIn("good", registry)
        result = registry.run_all({"scope": "test"})
        titles = {f["title"] for f in result["findings"]}
        self.assertEqual(titles, {"found", "fn finding"})
        good = next(f for f in result["findings"] if f["title"] == "found")
        self.assertEqual(good["detector"], "good")
        self.assertEqual(good["vuln_class"], "reentrancy")
        self.assertEqual(len(result["errors"]), 1)
        self.assertEqual(result["errors"][0]["plugin"], "broken")

    def test_load_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "alpha.py").write_text(
                "from sentinel.plugins import DetectorPlugin\n"
                "class Alpha(DetectorPlugin):\n"
                "    name = 'alpha'\n"
                "    vuln_class = 'xss'\n"
                "    def analyze(self, context):\n"
                "        return [{'title': 'alpha finding'}]\n"
                "def register(registry):\n"
                "    registry.register(Alpha())\n")
            Path(tmp, "beta.py").write_text(
                "from sentinel.plugins import DetectorPlugin\n"
                "class Beta(DetectorPlugin):\n"
                "    name = 'beta'\n"
                "    vuln_class = 'sqli'\n"
                "    def analyze(self, context):\n"
                "        return []\n")
            Path(tmp, "broken.py").write_text("raise RuntimeError('nope')\n")
            Path(tmp, "_skipped.py").write_text("raise RuntimeError('x')\n")
            registry = PluginRegistry()
            summary = registry.load_directory(tmp)
        self.assertEqual(sorted(summary["loaded"]), ["alpha", "beta"])
        self.assertEqual(len(summary["errors"]), 1)
        result = registry.run_all({})
        self.assertEqual(result["findings"][0]["title"], "alpha finding")

    def test_load_entrypoints(self):
        class FakeEntryPoint:
            name = "fake-detector"

            def load(self):
                return _GoodPlugin()

        class FakeEntryPoints:
            def select(self, group):
                assert group == "sentinel.detectors"
                return [FakeEntryPoint()]

        registry = PluginRegistry()
        with mock.patch(
                "sentinel.plugins.importlib.metadata.entry_points",
                return_value=FakeEntryPoints()):
            summary = registry.load_entrypoints()
        self.assertEqual(summary["loaded"], ["good"])
        self.assertEqual(summary["errors"], [])
        # A group with nothing installed is empty, not an error.
        empty = PluginRegistry().load_entrypoints("sentinel.nonexistent")
        self.assertEqual(empty["loaded"], [])


class TestMCPServer(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore(":memory:")
        self.addCleanup(self.store.close)
        self.store.remember_finding(FINDING, protocol_type="lending")
        self.tig = TIG(":memory:")
        self.addCleanup(self.tig.close)
        self.server = MCPServer(
            scope=Scope(domains=["example.com", "*.acme.test"]),
            tig=self.tig, memory_store=self.store)

    def request(self, method, params=None, request_id=1):
        return self.server.handle_request({
            "jsonrpc": "2.0", "id": request_id,
            "method": method, "params": params or {}})

    def test_initialize_and_tools_list(self):
        response = self.request("initialize")
        self.assertEqual(
            response["result"]["serverInfo"]["name"], "sentinel")
        tools = self.request("tools/list")["result"]["tools"]
        self.assertEqual({t["name"] for t in tools},
                         {"scope_check", "tig_export", "memory_search"})

    def test_scope_check_tool(self):
        response = self.request("tools/call", {
            "name": "scope_check",
            "arguments": {"host": "api.acme.test"}})
        result = response["result"]
        self.assertFalse(result["isError"])
        self.assertTrue(result["structuredContent"]["in_scope"])
        response = self.request("tools/call", {
            "name": "scope_check",
            "arguments": {"host": "evil.test"}})
        self.assertFalse(
            response["result"]["structuredContent"]["in_scope"])

    def test_memory_search_and_tig_export_tools(self):
        response = self.request("tools/call", {
            "name": "memory_search",
            "arguments": {"query": "oracle price manipulation", "k": 1}})
        matches = response["result"]["structuredContent"]["matches"]
        self.assertEqual(matches[0]["vuln_class"], "oracle-manipulation")
        response = self.request("tools/call", {"name": "tig_export"})
        self.assertIn("nodes", response["result"]["structuredContent"])

    def test_protocol_errors_and_notifications(self):
        response = self.request("nope/method")
        self.assertEqual(response["error"]["code"], -32601)
        notification = self.server.handle_request({
            "jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(notification)
        invalid = self.server.handle_request({"method": "ping"})
        self.assertEqual(invalid["error"]["code"], -32600)
        unknown_tool = self.request("tools/call", {"name": "nope"})
        self.assertTrue(unknown_tool["result"]["isError"])

    def test_missing_dependencies_report_error(self):
        bare = MCPServer()
        result = bare.call_tool("memory_search", {"query": "x"})
        self.assertTrue(result["isError"])


class TestMCPClient(unittest.TestCase):
    def test_config_loader_examples_and_file(self):
        config = load_mcp_config()
        for name in ("burp", "etherscan", "foundry", "browser"):
            self.assertIn(name, config)
            self.assertEqual(config[name]["name"], name)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mcp.json"
            path.write_text(json.dumps({"mcpServers": {
                "local": {"command": "python3 -m server"}}}))
            loaded = load_mcp_config(path)
        self.assertEqual(loaded["local"]["command"],
                         ["python3", "-m", "server"])

    def test_client_against_in_process_server_script(self):
        script = (
            "from sentinel.mcp import MCPServer\n"
            "from sentinel.scope import Scope\n"
            "MCPServer(scope=Scope(domains=['example.com'])).serve_stdio()\n"
        )
        config = {
            "name": "sentinel-self",
            "command": [sys.executable, "-c", script],
            "env": {"PYTHONPATH": str(SRC_DIR)},
            "timeout": 10,
        }
        with MCPClient(config) as client:
            self.assertEqual(
                client.server_info["serverInfo"]["name"], "sentinel")
            tools = client.list_tools()
            self.assertEqual({t["name"] for t in tools},
                             {"scope_check", "tig_export", "memory_search"})
            result = client.call_tool("scope_check",
                                      {"host": "example.com"})
            self.assertTrue(result["structuredContent"]["in_scope"])
            self.assertEqual(client.ping(), {})

    def test_client_missing_command_raises(self):
        client = MCPClient({"name": "ghost",
                            "command": ["sentinel-no-such-binary-xyz"]})
        with self.assertRaises(MCPError):
            client.start()


class _OriginHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        body = b"origin-ok:" + self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        payload = self.rfile.read(length)
        body = b"echo:" + payload
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestEgressProxy(unittest.TestCase):
    def setUp(self):
        self.origin = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), _OriginHandler)
        self.origin.daemon_threads = True
        self.origin_port = self.origin.server_address[1]
        self.origin_thread = threading.Thread(
            target=self.origin.serve_forever, daemon=True)
        self.origin_thread.start()
        self.addCleanup(self.origin.shutdown)
        self.addCleanup(self.origin.server_close)

        self.proxy = ScopeEgressProxy(
            Scope(domains=["127.0.0.1", "*.acme.test"],
                  excluded_domains=["blocked.acme.test"]))
        _, self.proxy_port = self.proxy.serve_in_thread()
        self.addCleanup(self.proxy.shutdown)

    def through_proxy(self, method, url, body=None):
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.proxy_port, timeout=10)
        conn.request(method, url, body=body)
        response = conn.getresponse()
        payload = response.read()
        conn.close()
        return response.status, payload

    def test_check_host(self):
        self.assertTrue(self.proxy.check_host("127.0.0.1"))
        self.assertTrue(self.proxy.check_host("127.0.0.1:8545"))
        self.assertTrue(self.proxy.check_host("api.acme.test"))
        self.assertFalse(self.proxy.check_host("blocked.acme.test"))
        self.assertFalse(self.proxy.check_host("example.com"))
        self.assertFalse(self.proxy.check_host(""))

    def test_allowed_absolute_uri_forwarded(self):
        status, payload = self.through_proxy(
            "GET", f"http://127.0.0.1:{self.origin_port}/hello")
        self.assertEqual(status, 200)
        self.assertEqual(payload, b"origin-ok:/hello")
        status, payload = self.through_proxy(
            "POST", f"http://127.0.0.1:{self.origin_port}/submit",
            body=b"ping")
        self.assertEqual(status, 200)
        self.assertEqual(payload, b"echo:ping")

    def test_denied_host_gets_403_without_connecting(self):
        status, payload = self.through_proxy("GET", "http://example.com/")
        self.assertEqual(status, 403)
        self.assertIn(b"not in scope", payload)
        denied = [e for e in self.proxy.audit_log if not e["allowed"]]
        self.assertEqual(denied[-1]["host"], "example.com")

    def test_connect_denied_and_allowed(self):
        with socket.create_connection(
                ("127.0.0.1", self.proxy_port), timeout=10) as sock:
            sock.sendall(b"CONNECT example.com:443 HTTP/1.1\r\n"
                         b"Host: example.com:443\r\n\r\n")
            response = sock.recv(4096)
        self.assertIn(b"403", response.splitlines()[0])

        with socket.create_connection(
                ("127.0.0.1", self.proxy_port), timeout=10) as sock:
            sock.sendall(
                f"CONNECT 127.0.0.1:{self.origin_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.origin_port}\r\n\r\n".encode())
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
            self.assertIn(b"200", response.splitlines()[0])
            sock.sendall(b"GET /tunneled HTTP/1.1\r\n"
                         b"Host: 127.0.0.1\r\nConnection: close\r\n\r\n")
            payload = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                payload += chunk
        self.assertIn(b"origin-ok:/tunneled", payload)

    def test_audit_log_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            proxy = ScopeEgressProxy(
                Scope(domains=["127.0.0.1"]), audit_log_path=path)
            self.assertTrue(proxy.check_host("127.0.0.1"))
            proxy._audit("GET", "127.0.0.1", 80, True, "forwarded")
            lines = path.read_text().strip().splitlines()
        self.assertEqual(json.loads(lines[0])["host"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
