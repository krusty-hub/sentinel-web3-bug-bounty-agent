import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sentinel.http_client import HttpClient, HttpResponse, redact_headers
from sentinel.intel import (
    ProtocolIntelligenceSheet,
    analyze_local_repo,
    build_intelligence_sheet,
)
from sentinel.mapper import (
    EndpointFuzzer,
    GraphQLClient,
    build_surface_map,
    extract_auth_flows,
    extract_js_surface,
    map_abi,
    map_solidity_surface,
    parse_graphql_schema,
    parse_openapi,
    run_ffuf,
    run_nuclei,
    subdomain_permutations,
    tool_status,
)
from sentinel.ratelimit import RateLimiter
from sentinel.recon_clients import (
    EIP1822_PROXIABLE_SLOT,
    EIP1967_ADMIN_SLOT,
    EIP1967_BEACON_SLOT,
    EIP1967_IMPL_SLOT,
    BlockscoutClient,
    CensysClient,
    CrtShClient,
    DefiLlamaClient,
    DecompilerClient,
    ExplorerClient,
    GitHubClient,
    JsonRpcClient,
    SecurityTrailsClient,
    ShodanClient,
    SoloditClient,
    SourcifyClient,
    WaybackClient,
    classify_admin,
    detect_proxy,
    extract_selectors,
)
from sentinel.scope import Scope, ScopeViolation

ENV_KEYS = [
    "GITHUB_TOKEN", "ETHERSCAN_API_KEY", "SHODAN_API_KEY",
    "CENSYS_API_ID", "CENSYS_API_SECRET", "SECURITYTRAILS_API_KEY",
    "DEDAUB_API_KEY", "DEDAUB_API_URL",
]


class FakeTransport:
    """Records calls, replies from a handler function."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append({
            "method": method, "url": url, "headers": dict(headers),
            "body": body, "timeout": timeout,
        })
        result = self.handler(method, url, headers, body)
        if isinstance(result, HttpResponse):
            return result
        status, payload = result
        if isinstance(payload, (dict, list, int, float)):
            body_bytes = json.dumps(payload).encode()
        elif isinstance(payload, str):
            body_bytes = payload.encode()
        else:
            body_bytes = payload
        return HttpResponse(status=status, headers={}, body=body_bytes,
                            url=url, elapsed_ms=1.0)


def client_for(handler, **kwargs):
    transport = FakeTransport(handler)
    return HttpClient(transport=transport, **kwargs), transport


class ReconMapperTestCase(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(
            os.environ, {key: "" for key in ENV_KEYS}
        )
        patcher.start()
        self.addCleanup(patcher.stop)


class HttpClientTests(ReconMapperTestCase):
    def test_get_rotates_user_agents_and_logs_redacted(self):
        http, transport = client_for(
            lambda m, u, h, b: (200, {"ok": True}),
            user_agents=["UA-1", "UA-2"],
        )
        http.get("https://example.com/a",
                 headers={"Authorization": "Bearer secret-value"})
        http.get("https://example.com/b")
        self.assertEqual(transport.calls[0]["headers"]["User-Agent"], "UA-1")
        self.assertEqual(transport.calls[1]["headers"]["User-Agent"], "UA-2")
        self.assertEqual(http.capture_log[0]["status"], 200)
        self.assertEqual(
            http.capture_log[0]["headers"]["Authorization"], "***"
        )
        self.assertNotIn("secret-value", json.dumps(http.capture_log))

    def test_scope_refusal_and_exemption(self):
        scope = Scope(name="t", domains=["example.com"])
        http, transport = client_for(
            lambda m, u, h, b: (200, {}), scope=scope
        )
        with self.assertRaises(ScopeViolation):
            http.get("https://other.com/")
        self.assertEqual(transport.calls, [])
        http.get("https://crt.sh/?q=x", scope_exempt=True)
        http.get("https://app.example.com/")
        self.assertEqual(len(transport.calls), 2)

    def test_rate_limiter_wait_and_acquire(self):
        waits = []

        class AcquireLimiter:
            def acquire(self, host):
                waits.append(("acquire", host))

        http, _ = client_for(
            lambda m, u, h, b: (200, {}), rate_limiter=AcquireLimiter()
        )
        http.get("https://api.example.com/x")
        self.assertEqual(waits, [("acquire", "api.example.com")])

        real = RateLimiter(min_interval=0)
        http2, _ = client_for(
            lambda m, u, h, b: (200, {}), rate_limiter=real
        )
        self.assertEqual(http2.get("https://example.com/").status, 200)

    def test_post_json_body_and_response_helpers(self):
        http, transport = client_for(lambda m, u, h, b: (201, "hello"))
        response = http.post("https://example.com/x", json_body={"a": 1})
        self.assertEqual(json.loads(transport.calls[0]["body"]), {"a": 1})
        self.assertEqual(
            transport.calls[0]["headers"]["Content-Type"],
            "application/json",
        )
        self.assertEqual(response.text, "hello")
        self.assertTrue(response.ok)
        head = http.head("https://example.com/x")
        self.assertEqual(head.status, 201)
        self.assertEqual(transport.calls[1]["method"], "HEAD")

    def test_redact_headers_masks_cookie_and_api_key(self):
        redacted = redact_headers({
            "Cookie": "session=abc", "X-Api-Key": "k", "Accept": "json",
        })
        self.assertEqual(redacted["Cookie"], "***")
        self.assertEqual(redacted["X-Api-Key"], "***")
        self.assertEqual(redacted["Accept"], "json")


class ReconClientTests(ReconMapperTestCase):
    def test_crtsh_subdomains(self):
        payload = [
            {"name_value": "app.example.com\n*.api.example.com"},
            {"name_value": "example.com\nother.com"},
        ]
        http, transport = client_for(lambda m, u, h, b: (200, payload))
        result = CrtShClient(http).subdomains("example.com")
        self.assertEqual(
            result, ["api.example.com", "app.example.com", "example.com"]
        )
        self.assertIn("crt.sh", transport.calls[0]["url"])
        self.assertIn("output=json", transport.calls[0]["url"])

    def test_wayback_snapshots(self):
        payload = [
            ["timestamp", "original", "statuscode", "mimetype", "digest"],
            ["20240101000000", "https://example.com/", "200",
             "text/html", "ABC"],
        ]
        http, transport = client_for(lambda m, u, h, b: (200, payload))
        result = WaybackClient(http).snapshots("https://example.com/", 5)
        self.assertEqual(result[0]["timestamp"], "20240101000000")
        self.assertIn("cdx/search/cdx", transport.calls[0]["url"])
        self.assertIn("limit=5", transport.calls[0]["url"])

    def test_github_with_token(self):
        def handler(method, url, headers, body):
            if "/search/repositories" in url:
                return 200, {"items": [{"full_name": "o/r"}]}
            if "/git/trees/" in url:
                return 200, {"tree": [{"path": "src"}]}
            if url.endswith("/commits?per_page=30"):
                return 200, [{"sha": "abc"}]
            return 200, {"full_name": "o/r", "stargazers_count": 3}

        http, transport = client_for(handler)
        client = GitHubClient(http, token="tok123")
        self.assertTrue(client.status()["configured"])
        self.assertEqual(client.repo("o", "r")["stargazers_count"], 3)
        self.assertEqual(client.commits("o", "r")[0]["sha"], "abc")
        self.assertEqual(client.search_repos("vault")[0]["full_name"], "o/r")
        self.assertEqual(client.tree("o", "r")["tree"][0]["path"], "src")
        self.assertEqual(
            transport.calls[0]["headers"]["Authorization"], "Bearer tok123"
        )
        self.assertNotIn("tok123", json.dumps(http.capture_log))

    def test_github_without_token_still_configured(self):
        http, _ = client_for(lambda m, u, h, b: (200, {}))
        status = GitHubClient(http).status()
        self.assertTrue(status["configured"])
        self.assertIn("unauthenticated", status["detail"])

    def test_explorer_v2_chainid_and_parsing(self):
        def handler(method, url, headers, body):
            if "action=getsourcecode" in url:
                return 200, {"status": "1", "result": [
                    {"ContractName": "Vault", "SourceCode": "contract V {}"}
                ]}
            if "action=getabi" in url:
                return 200, {"status": "1", "result": json.dumps(
                    [{"type": "function", "name": "deposit"}]
                )}
            return 200, {"status": "1", "result": [{"hash": "0xabc"}]}

        http, transport = client_for(handler)
        client = ExplorerClient(http, chain_id=8453, api_key="key1")
        source = client.contract_source("0x" + "1" * 40)
        self.assertEqual(source["ContractName"], "Vault")
        self.assertEqual(client.abi("0x" + "1" * 40)[0]["name"], "deposit")
        self.assertEqual(client.txlist("0x" + "1" * 40)[0]["hash"], "0xabc")
        self.assertIn("api.etherscan.io/v2/api", transport.calls[0]["url"])
        self.assertIn("chainid=8453", transport.calls[0]["url"])
        self.assertIn("apikey=key1", transport.calls[0]["url"])

    def test_explorer_missing_key(self):
        http, transport = client_for(lambda m, u, h, b: (200, {}))
        client = ExplorerClient(http)
        self.assertFalse(client.status()["configured"])
        result = client.contract_source("0x" + "1" * 40)
        self.assertEqual(result["error"], "missing_key")
        self.assertEqual(transport.calls, [])

    def test_blockscout(self):
        http, transport = client_for(
            lambda m, u, h, b: (200, {"is_contract": True, "name": "Vault"})
        )
        client = BlockscoutClient(http, "https://base.blockscout.com/")
        self.assertTrue(client.address_info("0xabc")["is_contract"])
        self.assertEqual(client.contract("0xabc")["name"], "Vault")
        self.assertIn(
            "/api/v2/addresses/0xabc", transport.calls[0]["url"]
        )
        self.assertIn(
            "/api/v2/smart-contracts/0xabc", transport.calls[1]["url"]
        )

    def test_sourcify_check_and_metadata_404(self):
        def handler(method, url, headers, body):
            if "check-by-addresses" in url:
                return 200, [{"address": "0xabc", "status": "perfect"}]
            return 404, "not found"

        http, transport = client_for(handler)
        client = SourcifyClient(http)
        self.assertEqual(client.check("0xabc", 1)["status"], "perfect")
        self.assertEqual(client.metadata("0xabc", 1)["status"], "not_found")
        self.assertIn("chainIds=1", transport.calls[0]["url"])

    def test_defillama(self):
        def handler(method, url, headers, body):
            if "/tvl/" in url:
                return 200, 1234567.5
            return 200, {"name": "Proto", "tvl": [{"totalLiquidityUSD": 1}]}

        http, _ = client_for(handler)
        client = DefiLlamaClient(http)
        self.assertEqual(client.protocol("proto")["name"], "Proto")
        self.assertEqual(client.tvl("proto"), {"slug": "proto",
                                                "tvl": 1234567.5})

    def test_shodan_and_missing_key(self):
        http, transport = client_for(
            lambda m, u, h, b: (200, {"ip_str": "1.2.3.4", "matches": []})
        )
        missing = ShodanClient(http)
        self.assertFalse(missing.status()["configured"])
        self.assertEqual(missing.host("1.2.3.4")["error"], "missing_key")
        client = ShodanClient(http, api_key="shodan-key")
        self.assertEqual(client.host("1.2.3.4")["ip_str"], "1.2.3.4")
        self.assertIn("key=shodan-key", transport.calls[0]["url"])
        self.assertIn("matches", client.search("product:nginx"))

    def test_censys_basic_auth_and_missing_key(self):
        http, transport = client_for(
            lambda m, u, h, b: (200, {"result": {"hits": []}})
        )
        self.assertFalse(CensysClient(http).status()["configured"])
        client = CensysClient(http, api_id="myid", api_secret="mysecret")
        client.search_hosts("services.service_name: HTTP")
        expected = "Basic " + base64.b64encode(b"myid:mysecret").decode()
        self.assertEqual(
            transport.calls[0]["headers"]["Authorization"], expected
        )
        self.assertIn("search.censys.io/api/v2/hosts/search",
                      transport.calls[0]["url"])

    def test_securitytrails_and_missing_key(self):
        def handler(method, url, headers, body):
            if url.endswith("/subdomains"):
                return 200, {"subdomains": ["app", "api"]}
            return 200, {"records": []}

        http, transport = client_for(handler)
        self.assertFalse(SecurityTrailsClient(http).status()["configured"])
        client = SecurityTrailsClient(http, api_key="st-key")
        self.assertEqual(
            client.subdomains("example.com"),
            ["api.example.com", "app.example.com"],
        )
        self.assertEqual(
            transport.calls[0]["headers"]["APIKEY"], "st-key"
        )
        self.assertIn("records", client.dns_history("example.com"))

    def test_solodit_defensive_parse(self):
        http, _ = client_for(
            lambda m, u, h, b: (200, {"findings": [{"title": "Reentrancy"}]})
        )
        result = SoloditClient(http).search("reentrancy")
        self.assertEqual(result["count"], 1)
        http2, _ = client_for(lambda m, u, h, b: (200, {"weird": True}))
        result2 = SoloditClient(http2).search("x")
        self.assertEqual(result2["error"], "unexpected_shape")
        self.assertEqual(result2["results"], [])

    def test_decompiler_unavailable_honest(self):
        http, transport = client_for(lambda m, u, h, b: (200, {}))
        client = DecompilerClient(http)
        self.assertFalse(client.status()["configured"])
        result = client.decompile("0x63a9059cbb")
        self.assertFalse(result["available"])
        self.assertEqual(result["selectors"], ["0xa9059cbb"])
        self.assertEqual(transport.calls, [])

    def test_decompiler_configured_posts_bytecode(self):
        http, transport = client_for(
            lambda m, u, h, b: (200, {"source": "function f() {}"})
        )
        client = DecompilerClient(
            http, api_key="dkey", api_url="https://decompile.example/api"
        )
        self.assertTrue(client.status()["configured"])
        self.assertIn("source", client.decompile("0x00"))
        self.assertEqual(
            transport.calls[0]["headers"]["Authorization"], "Bearer dkey"
        )


class RpcAndProxyTests(ReconMapperTestCase):
    def rpc_client(self, slot_values, code="0x6000"):
        def handler(method, url, headers, body):
            payload = json.loads(body)
            rpc_method = payload["method"]
            if rpc_method == "eth_getStorageAt":
                slot = payload["params"][1]
                value = slot_values.get(slot, "0x" + "0" * 64)
                return 200, {"jsonrpc": "2.0", "id": payload["id"],
                             "result": value}
            if rpc_method == "eth_blockNumber":
                return 200, {"jsonrpc": "2.0", "id": payload["id"],
                             "result": "0x10"}
            if rpc_method == "eth_call":
                return 200, {"jsonrpc": "2.0", "id": payload["id"],
                             "result": "0x" + "0" * 63 + "1"}
            if rpc_method == "eth_getCode":
                return 200, {"jsonrpc": "2.0", "id": payload["id"],
                             "result": code}
            return 200, {"jsonrpc": "2.0", "id": payload["id"],
                         "error": {"code": -32601, "message": "nope"}}

        http, transport = client_for(handler)
        return JsonRpcClient(http, "https://rpc.example.com"), transport

    def test_rpc_methods(self):
        rpc, transport = self.rpc_client({})
        self.assertEqual(rpc.block_number(), 16)
        self.assertTrue(rpc.eth_call("0xabc", "0x8da5cb5b").endswith("1"))
        payload = json.loads(transport.calls[0]["body"])
        self.assertEqual(payload["method"], "eth_blockNumber")

    def test_detect_proxy_eip1967(self):
        impl = "0x" + "0" * 24 + "2" * 40
        admin = "0x" + "0" * 24 + "3" * 40
        rpc, _ = self.rpc_client({
            EIP1967_IMPL_SLOT: impl,
            EIP1967_ADMIN_SLOT: admin,
        })
        result = detect_proxy(rpc, "0x" + "1" * 40)
        self.assertTrue(result["is_proxy"])
        self.assertEqual(result["proxy_type"], "eip1967")
        self.assertEqual(result["implementation"], "0x" + "2" * 40)
        self.assertEqual(result["admin"], "0x" + "3" * 40)

    def test_detect_proxy_beacon_and_uups_and_none(self):
        beacon = "0x" + "0" * 24 + "4" * 40
        rpc, _ = self.rpc_client({EIP1967_BEACON_SLOT: beacon})
        result = detect_proxy(rpc, "0x" + "1" * 40)
        self.assertEqual(result["proxy_type"], "beacon")
        self.assertEqual(result["beacon"], "0x" + "4" * 40)

        proxiable = "0x" + "0" * 24 + "5" * 40
        rpc2, _ = self.rpc_client({EIP1822_PROXIABLE_SLOT: proxiable})
        result2 = detect_proxy(rpc2, "0x" + "1" * 40)
        self.assertEqual(result2["proxy_type"], "eip1822")
        self.assertEqual(result2["implementation"], "0x" + "5" * 40)

        rpc3, _ = self.rpc_client({})
        self.assertFalse(detect_proxy(rpc3, "0x" + "1" * 40)["is_proxy"])

    def test_extract_selectors_skips_push_data(self):
        # PUSH4 transfer, PUSH1 0x63 (data, not opcode), PUSH4 balanceOf
        bytecode = "0x63a9059cbb60636370a08231"
        self.assertEqual(
            extract_selectors(bytecode), ["0xa9059cbb", "0x70a08231"]
        )
        self.assertEqual(extract_selectors("0x"), [])
        self.assertEqual(extract_selectors("not hex"), [])

    def test_classify_admin(self):
        eoa = classify_admin("0x" + "1" * 40, "0x")
        self.assertEqual(eoa["classification"], "eoa")
        safe_code = "0x63e75235b863a0e67e2b636a761202"
        multisig = classify_admin("0x" + "2" * 40, safe_code)
        self.assertEqual(multisig["classification"], "multisig")
        timelock = classify_admin(
            "0x" + "3" * 40, "0x63f27a0c92", {"getMinDelay": 172800}
        )
        self.assertEqual(timelock["classification"], "timelock")
        unknown = classify_admin("0x" + "4" * 40)
        self.assertEqual(unknown["classification"], "unknown")


class MapperTests(ReconMapperTestCase):
    def test_extract_js_surface(self):
        secret = "sk_live_" + "a1" * 12
        js = f"""
        const api = "/api/v1/vaults?chain=8453&sort=tvl";
        fetch("/api/v1/deposit", {{method: "POST"}});
        const route = "/dashboard/settings";
        const supa = "https://xyz.supabase.co/rest/v1";
        const sentry = "https://abc@o1.ingest.sentry.io/123";
        const ws = "wss://stream.example.com/feed";
        const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
        const hidden = process.env.SERVICE_ROLE_SECRET;
        const stripe = "{secret}";
        function guard() {{ requireRole("admin"); return "operator"; }}
        const q = searchParams.get("tab");
        """
        surface = extract_js_surface(js)
        self.assertIn("/dashboard/settings", surface["routes"])
        self.assertIn("/api/v1/deposit", surface["api_paths"])
        self.assertIn("chain", surface["params"])
        self.assertIn("tab", surface["params"])
        self.assertIn("admin", surface["roles"])
        self.assertIn("operator", surface["roles"])
        self.assertIn("wss://stream.example.com/feed",
                      surface["websockets"])
        self.assertIn("xyz.supabase.co", surface["third_party"]["supabase"])
        self.assertTrue(surface["third_party"]["sentry"])
        env = {e["name"]: e["classification"] for e in surface["env_vars"]}
        self.assertEqual(env["NEXT_PUBLIC_SUPABASE_ANON_KEY"], "public")
        self.assertEqual(env["SERVICE_ROLE_SECRET"], "secret")
        kinds = [h["kind"] for h in surface["secret_hits"]]
        self.assertIn("stripe_secret_key", kinds)
        self.assertNotIn(secret, json.dumps(surface))

    def test_parse_openapi(self):
        spec = {
            "openapi": "3.0.0",
            "security": [{"bearerAuth": ["read"]}],
            "paths": {
                "/vaults/{id}": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": True,
                         "schema": {"type": "string"}}
                    ],
                    "get": {"operationId": "getVault"},
                    "post": {
                        "security": [{"bearerAuth": ["admin"]}],
                        "parameters": [
                            {"name": "dry_run", "in": "query",
                             "schema": {"type": "boolean"}}
                        ],
                    },
                },
                "/health": {"get": {"security": []}},
            },
        }
        endpoints = parse_openapi(spec)
        by_key = {(e["method"], e["path"]): e for e in endpoints}
        self.assertTrue(by_key[("GET", "/vaults/{id}")]["auth_required"])
        self.assertEqual(by_key[("GET", "/vaults/{id}")]["roles"], ["read"])
        self.assertIn("admin", by_key[("POST", "/vaults/{id}")]["roles"])
        self.assertFalse(by_key[("GET", "/health")]["auth_required"])
        param_names = [
            p["name"] for p in by_key[("POST", "/vaults/{id}")]["params"]
        ]
        self.assertEqual(param_names, ["id", "dry_run"])

    def test_parse_graphql_schema_and_client(self):
        data = {"data": {"__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "subscriptionType": None,
            "types": [
                {"kind": "OBJECT", "name": "Query",
                 "fields": [{"name": "vault"}, {"name": "user"}]},
                {"kind": "OBJECT", "name": "Mutation",
                 "fields": [{"name": "deposit"}]},
                {"kind": "OBJECT", "name": "__Schema", "fields": []},
                {"kind": "ENUM", "name": "Chain",
                 "enumValues": [{"name": "BASE"}]},
            ],
        }}}
        parsed = parse_graphql_schema(data)
        self.assertEqual(parsed["queries"], ["vault", "user"])
        self.assertEqual(parsed["mutations"], ["deposit"])
        self.assertNotIn("__Schema", [t["name"] for t in parsed["types"]])

        scope = Scope(name="t", domains=["example.com"])
        http, transport = client_for(
            lambda m, u, h, b: (200, data), scope=scope
        )
        client = GraphQLClient(http, "https://api.example.com/graphql",
                               scope=scope)
        result = client.introspect()
        self.assertEqual(result["queries"], ["vault", "user"])
        sent = json.loads(transport.calls[0]["body"])
        self.assertIn("__schema", sent["query"])

        blocked = GraphQLClient(http, "https://other.com/graphql",
                                scope=scope)
        with self.assertRaises(ScopeViolation):
            blocked.introspect()

    def test_extract_auth_flows(self):
        flows = extract_auth_flows([
            "Login with your account or sign up to register.",
            "Forgot password? Reset password here. OAuth and SIWE supported.",
            "Enable 2FA after login. Verify your email first.",
        ])
        ids = {node["id"] for node in flows["nodes"]}
        self.assertTrue(
            {"login", "register", "password_reset", "oauth", "siwe",
             "mfa", "email_verify"} <= ids
        )
        self.assertIn({"from": "login", "to": "mfa"}, flows["edges"])
        self.assertIn({"from": "siwe", "to": "login"}, flows["edges"])

    def test_subdomain_permutations(self):
        result = subdomain_permutations("app.example.com", ["api", "admin"])
        self.assertIn("api.app.example.com", result)
        self.assertIn("api-app.example.com", result)
        self.assertIn("app-admin.example.com", result)
        self.assertEqual(subdomain_permutations("nodot"), [])

    def test_fuzzer_refusal_and_hits(self):
        def handler(method, url, headers, body):
            if url.endswith("/admin") or url.endswith("/api/health"):
                return 200, "ok"
            if url.endswith("/login"):
                return 302, ""
            return 404, "no"

        scope = Scope(name="t", domains=["example.com"])
        http, _ = client_for(handler, scope=scope)
        fuzzer = EndpointFuzzer(
            http, scope=scope,
            wordlist=["/admin", "/api/health", "/login", "/missing"],
        )
        with self.assertRaises(PermissionError):
            fuzzer.run("https://app.example.com")
        result = fuzzer.run("https://app.example.com", authorized=True)
        self.assertEqual(result["tested"], 4)
        self.assertEqual(
            [hit["path"] for hit in result["hits"]],
            ["/admin", "/api/health", "/login"],
        )
        with self.assertRaises(ScopeViolation):
            fuzzer.run("https://other.com", authorized=True)

    def test_tool_adapters_unavailable_or_refused(self):
        status = tool_status("definitely-not-a-real-tool-xyz")
        self.assertFalse(status["available"])
        with mock.patch(
            "sentinel.mapper.shutil.which", return_value=None
        ):
            self.assertEqual(
                run_ffuf("https://example.com/FUZZ", "words.txt",
                         authorized=True)["error"],
                "unavailable",
            )
            self.assertEqual(
                run_nuclei("https://example.com",
                           authorized=True)["error"],
                "unavailable",
            )
        with mock.patch(
            "sentinel.mapper.shutil.which", return_value="/usr/bin/ffuf"
        ):
            self.assertEqual(
                run_ffuf("https://example.com/FUZZ", "words.txt")["error"],
                "not_authorized",
            )

    def test_map_abi(self):
        abi = [
            {"type": "constructor", "inputs": []},
            {"type": "function", "name": "deposit",
             "stateMutability": "payable",
             "inputs": [{"name": "amount", "type": "uint256"}],
             "outputs": []},
            {"type": "function", "name": "totalAssets",
             "stateMutability": "view", "inputs": [], "outputs": []},
            {"type": "function", "name": "setFee",
             "stateMutability": "nonpayable",
             "inputs": [{"name": "fee", "type": "uint256"}],
             "outputs": []},
            {"type": "event", "name": "Deposit", "inputs": []},
            {"type": "fallback", "stateMutability": "payable"},
        ]
        mapped = map_abi(abi)
        self.assertEqual(len(mapped["functions"]), 3)
        self.assertEqual(
            [f["name"] for f in mapped["state_readers"]], ["totalAssets"]
        )
        self.assertIn("setFee(uint256)", mapped["privileged_hints"])
        self.assertEqual(mapped["events"][0]["name"], "Deposit")
        self.assertTrue(mapped["has_fallback"])
        self.assertEqual(mapped["modifiers"], "unknown_from_abi")

    def test_map_solidity_surface(self):
        source = """
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.20;
        import "@openzeppelin/contracts/access/Ownable.sol";
        contract Vault is Ownable, TimelockController {
            uint256 public totalAssets;
            address private treasury;
            mapping(address => uint256) public balances;
            event Deposit(address indexed user, uint256 amount);
            modifier onlyKeeper() { _; }
            function deposit(uint256 amount) external payable {
                (bool ok, ) = treasury.call{value: amount}("");
                require(ok);
            }
            function setFee(uint256 fee) external onlyOwner {}
            function getMinDelay() public view returns (uint256) {
                return 1 days;
            }
        }
        """
        mapped = map_solidity_surface(source)
        self.assertEqual(mapped["contracts"][0]["name"], "Vault")
        self.assertIn("Ownable", mapped["contracts"][0]["inherits"])
        functions = {f["name"]: f for f in mapped["functions"]}
        self.assertEqual(functions["deposit"]["visibility"], "external")
        self.assertIn("payable", functions["deposit"]["mutability"])
        self.assertIn("onlyOwner", functions["setFee"]["modifiers"])
        state_names = {v["name"] for v in mapped["state_vars"]}
        self.assertTrue({"totalAssets", "treasury", "balances"} <= state_names)
        self.assertEqual(mapped["events"][0]["name"], "Deposit")
        self.assertIn("onlyKeeper", mapped["modifiers_defined"])
        self.assertTrue(mapped["external_calls"])
        self.assertTrue(mapped["has_timelock"])
        self.assertIn("onlyOwner", mapped["roles"])

    def test_build_surface_map_roundtrip(self):
        surface = build_surface_map(
            js_text='fetch("/api/v1/x")',
            domain="example.com",
            auth_texts="login and register",
        )
        data = surface.to_dict()
        self.assertIn("/api/v1/x", data["js"]["api_paths"])
        restored = type(surface).from_dict(data)
        self.assertEqual(restored.subdomains, surface.subdomains)


class IntelTests(ReconMapperTestCase):
    def test_sheet_roundtrip(self):
        sheet = ProtocolIntelligenceSheet(name="proto", domains=["x.com"])
        restored = ProtocolIntelligenceSheet.from_dict(sheet.to_dict())
        self.assertEqual(restored.name, "proto")
        self.assertEqual(restored.domains, ["x.com"])

    def test_build_sheet_with_fake_clients(self):
        class FakeCrtSh:
            def status(self):
                return {"configured": True, "detail": "ok"}

            def subdomains(self, domain):
                return ["app.example.com", "evil.other.com"]

        class FakeExplorer:
            def status(self):
                return {"configured": True, "detail": "ok"}

            def contract_source(self, address):
                return {"ContractName": "", "SourceCode": "",
                        "CompilerVersion": ""}

        class FakeMissing:
            def status(self):
                return {"configured": False, "detail": "no key"}

            def subdomains(self, domain):
                raise AssertionError("must not be called")

        class FakeBroken:
            def status(self):
                return {"configured": True, "detail": "ok"}

            def search(self, query):
                raise RuntimeError("boom")

        scope = Scope(
            name="example-protocol",
            protocol_type="lending",
            domains=["example.com", "*.example.com"],
            contracts=[],
            chain_ids=[1],
        )
        from sentinel.scope import ContractScope
        scope.contracts.append(
            ContractScope("0x" + "1" * 40, 1, "Vault")
        )
        sheet = build_intelligence_sheet(
            scope,
            clients={
                "crtsh": FakeCrtSh(),
                "securitytrails": FakeMissing(),
                "explorer": FakeExplorer(),
                "solodit": FakeBroken(),
                "unknown_thing": FakeCrtSh(),
            },
            local_inputs={
                "contracts": [{
                    "address": "0x" + "2" * 40,
                    "chain_id": 1,
                    "is_proxy": True,
                    "admin_type": "eoa",
                }],
            },
        )
        self.assertEqual(sheet.sources["crtsh"]["status"], "ok")
        self.assertEqual(
            sheet.sources["securitytrails"]["status"], "missing_key"
        )
        self.assertEqual(sheet.sources["solodit"]["status"], "error")
        self.assertEqual(sheet.sources["github"]["status"], "skipped")
        self.assertEqual(
            sheet.sources["unknown_thing"]["status"], "skipped"
        )
        self.assertIn("app.example.com", sheet.subdomains)
        self.assertNotIn("evil.other.com", sheet.subdomains)
        kinds = {a["kind"] for a in sheet.anomalies}
        self.assertIn("unverified_contract", kinds)
        self.assertIn("eoa_admin", kinds)
        self.assertIn("proxy_without_timelock", kinds)
        titles = [h["title"] for h in sheet.attack_hypotheses]
        self.assertTrue(any("Oracle" in t for t in titles))
        self.assertTrue(any("Single key" in t for t in titles))
        json.dumps(sheet.to_dict())

    def test_build_sheet_no_clients_never_raises(self):
        scope = Scope(name="bare", protocol_type="bridge",
                      domains=["example.com"])
        sheet = build_intelligence_sheet(scope)
        self.assertEqual(sheet.sources["crtsh"]["status"], "skipped")
        self.assertTrue(sheet.attack_hypotheses)
        self.assertTrue(sheet.trust_boundaries)

    def test_analyze_local_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(json.dumps({
                "dependencies": {"next": "14", "react": "18",
                                 "ethers": "6"},
                "devDependencies": {"hardhat": "2", "typescript": "5"},
                "scripts": {"build": "next build"},
            }))
            (root / "foundry.toml").write_text(
                '[profile.default]\nsolc_version = "0.8.24"\n'
            )
            (root / "requirements.txt").write_text("requests==2.32\n")
            (root / "Dockerfile").write_text("FROM node:20-alpine\n")
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text("name: ci\n")
            contracts = root / "contracts"
            contracts.mkdir()
            (contracts / "Vault.sol").write_text(
                "pragma solidity ^0.8.24;\ncontract Vault {}\n"
            )
            secret = "sk_live_" + "b2" * 12
            (root / "config.js").write_text(f'const k = "{secret}";\n')
            ignored = root / "node_modules" / "pkg"
            ignored.mkdir(parents=True)
            (ignored / "index.js").write_text(
                f'const k = "{secret}";\n'
            )
            result = analyze_local_repo(str(root))
            tech = result["tech_stack"]
            self.assertIn("nextjs", tech["frameworks"])
            self.assertIn("foundry", tech["tools"])
            self.assertIn("hardhat", tech["tools"])
            self.assertIn("github_actions", tech["tools"])
            self.assertEqual(tech["solc_version"], "0.8.24")
            self.assertEqual(tech["docker_base"], "node:20-alpine")
            self.assertIn("solidity", tech["languages"])
            self.assertIn("python", tech["languages"])
            self.assertGreater(result["inventory"]["total_files"], 5)
            secret_hits = [
                h for h in result["secrets"]
                if h["classification"] == "secret"
            ]
            self.assertEqual(len(secret_hits), 1)
            self.assertEqual(secret_hits[0]["file"], "config.js")
            self.assertNotIn(secret, json.dumps(result))

    def test_analyze_local_repo_missing_path(self):
        result = analyze_local_repo("/nonexistent/path/xyz")
        self.assertEqual(result["error"], "not_found")


if __name__ == "__main__":
    unittest.main()
