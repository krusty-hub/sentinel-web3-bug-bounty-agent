import unittest
from urllib.parse import parse_qs, urlparse

from sentinel.agents import EngagementContext, MapperAgent, Web2HunterAgent
from sentinel.http_client import HttpClient
from sentinel.scope import Scope, ScopeViolation
from sentinel.tig import TIG
from sentinel.web_checks import (
    SensitiveRouteChecker, SqliDifferentialTester, is_sensitive_route,
    sensitive_route_candidates, sqli_candidates)

from tests.fixture_server import start_fixture_server


class FakeResponse:
    def __init__(self, body, status=200, headers=None):
        self.body = body.encode()
        self.status = status
        self.headers = headers or {"Content-Type": "text/html"}
        self.url = ""

    @property
    def text(self):
        return self.body.decode()


class FakeScope:
    def is_url_in_scope(self, url):
        return "example.com" in url


class SpaClient:
    def __init__(self):
        self.requests = []

    def request(self, method, url, headers=None):
        self.requests.append(url)
        return FakeResponse(
            "<html><title>App</title><body>same shell</body></html>")


class WebChecksTests(unittest.TestCase):
    def test_sqli_confirmed_on_fixture(self):
        scope = Scope(name="fixture", domains=["127.0.0.1"])
        with start_fixture_server() as base:
            tester = SqliDifferentialTester(
                HttpClient(scope=scope), scope, authorized=True)
            result = tester.test(f"{base}/api/search?q=sentinel", "q")
        self.assertEqual(result["verdict"], "confirmed")
        self.assertTrue(result["evidence"]["error_differential"])
        self.assertEqual(tester.request_count, 4)
        self.assertNotIn("SLEEP", str(result))
        self.assertNotIn("UNION", str(result).upper())

    def test_sqli_safe_and_gates(self):
        scope = Scope(name="fixture", domains=["127.0.0.1"])
        with start_fixture_server() as base:
            tester = SqliDifferentialTester(
                HttpClient(scope=scope), scope, authorized=True)
            result = tester.test(f"{base}/api/me?q=sentinel", "q")
            self.assertEqual(result["verdict"], "inconclusive")
            with self.assertRaises(PermissionError):
                SqliDifferentialTester(
                    HttpClient(scope=scope), scope, False).test(
                        f"{base}/api/search", "q")
            with self.assertRaises(ScopeViolation):
                tester.test("https://other.example/search", "q")

    def test_sensitive_routes_fixture(self):
        scope = Scope(name="fixture", domains=["127.0.0.1"])
        with start_fixture_server() as base:
            checker = SensitiveRouteChecker(
                HttpClient(scope=scope), scope, authorized=True)
            env = checker.test(f"{base}/.env", source="standard_path")
            admin = checker.test(f"{base}/admin", source="standard_path")
            protected = checker.test(f"{base}/api/admin", source="bundle_route")
        self.assertEqual(env["verdict"], "confirmed")
        self.assertNotIn("fixture-secret-value", str(env))
        self.assertEqual(admin["verdict"], "confirmed")
        self.assertEqual(protected["verdict"], "not_vulnerable")

    def test_spa_fallback_not_admin_bypass(self):
        checker = SensitiveRouteChecker(SpaClient(), FakeScope(), True)
        result = checker.test("https://example.com/admin")
        self.assertEqual(result["verdict"], "not_vulnerable")
        self.assertTrue(result["evidence"]["spa_fallback"])

    def test_candidate_generation(self):
        surface = {
            "web_pages": [{"url": "https://example.com/",
                           "status": 200,
                           "links": ["https://example.com/admin"]}],
            "xss_candidates": [
                {"url": "https://example.com/search?q=x", "param": "q",
                 "source": "link"}],
            "routes": ["/api/admin", "/api/search?query=1", "/about"],
            "params": ["query"],
        }
        self.assertIn(sqli_candidates(surface)[0]["param"], ("q", "query"))
        urls = {c["url"] for c in sensitive_route_candidates(surface)}
        self.assertIn("https://example.com/api/admin", urls)
        self.assertIn("https://example.com/.env", urls)
        self.assertTrue(is_sensitive_route("/api/internal/config"))
        self.assertFalse(is_sensitive_route("/admin/login"))

    def test_mapper_fetches_bundle_source_map_and_keys(self):
        scope = Scope(name="fixture", domains=["127.0.0.1"])
        with start_fixture_server() as base, TIG(":memory:") as tig:
            ctx = EngagementContext(
                scope=scope, tig=tig, inputs={"web_urls": [base + "/"]},
                http=HttpClient(scope=scope))
            surface = MapperAgent().run(ctx)["surface_map"]
            findings_ctx = EngagementContext(
                scope=scope, tig=tig,
                inputs={"authorized_active": True, "sqli_checks": True,
                        "exposed_checks": True, "admin_checks": True},
                http=HttpClient(scope=scope))
            result = Web2HunterAgent().run(findings_ctx)
            findings = tig.list_findings()
        self.assertEqual(surface["web_request_count"], 3)
        self.assertTrue(surface["source_maps"][0]["sources_content_present"])
        self.assertIn("/api/internal/config", surface["routes"])
        classifications = {hit["classification"]
                           for hit in surface["secret_hits"]}
        self.assertIn("secret", classifications)
        self.assertIn("public", classifications)
        self.assertNotIn("51H7qwertysecretkey", str(surface))
        self.assertTrue(any(f.vuln_class == "secret_exposure"
                            for f in findings))
        self.assertTrue(any(r["test"] == "sqli_differential"
                            for r in result["active_results"]))
        self.assertTrue(any(r["test"] == "sensitive_route_unauthenticated"
                            for r in result["active_results"]))


if __name__ == "__main__":
    unittest.main()


class PrecisionTests(unittest.TestCase):
    def test_js_route_and_param_precision(self):
        from sentinel.mapper import extract_js_surface
        surface = extract_js_surface(
            "fetch(`/api/address/${addr}?address=1&amp;utm_source=x`);"
            "const x='api/search?query=1';"
            "const u='https://example.com/?__cf_chl_tk=1&height=2';")
        self.assertIn("/api/address/{id}", surface["routes"])
        self.assertIn("/api/search", surface["routes"])
        self.assertIn("address", surface["params"])
        self.assertIn("query", surface["params"])
        self.assertIn("height", surface["params"])
        self.assertNotIn("utm_source", surface["params"])
        self.assertNotIn("__cf_chl_tk", surface["params"])

    def test_generic_cloudflare_403_does_not_stop_host(self):
        class Client:
            def __init__(self):
                self.requests = []

            def request(self, method, url, headers=None):
                self.requests.append(url)
                if url.endswith("/.env"):
                    return FakeResponse(
                        "<html>cloudflare error page</html>", 403)
                return FakeResponse("<html>not found</html>", 404)

        client = Client()
        checker = SensitiveRouteChecker(client, FakeScope(), True)
        first = checker.test("https://example.com/.env")
        second = checker.test("https://example.com/admin")
        self.assertEqual(first["verdict"], "not_vulnerable")
        self.assertEqual(second["verdict"], "not_vulnerable")
        self.assertEqual(checker.request_count, 3)


class SqliPrecisionTests(unittest.TestCase):
    def test_404_baseline_never_confirms(self):
        class Client:
            def request(self, method, url, headers=None):
                value = parse_qs(urlparse(url).query)["q"][0]
                if "AND '1'='2" in value:
                    return FakeResponse("different syntax error", 404)
                return FakeResponse("not found sentinel", 404)

        tester = SqliDifferentialTester(Client(), FakeScope(), True)
        result = tester.test("https://example.com/api/missing?q=x", "q")
        self.assertEqual(result["verdict"], "inconclusive")

    def test_bundle_params_require_route_cooccurrence(self):
        surface = {
            "web_pages": [{"url": "https://example.com/", "status": 200}],
            "routes": ["/api/services"],
            "params": ["width", "query"],
            "param_routes": [{"route": "/api/search", "param": "query"}],
            "xss_candidates": [],
        }
        candidates = sqli_candidates(surface)
        self.assertEqual([(c["url"], c["param"]) for c in candidates],
                         [("https://example.com/api/search", "query")])

    def test_media_param_routes_are_not_sqli_candidates(self):
        surface = {
            "web_pages": [{"url": "https://example.com/", "status": 200}],
            "routes": [], "params": [], "xss_candidates": [],
            "param_routes": [
                {"route": "/media/abc", "param": "name",
                 "origin": "https://example.com"},
                {"route": "/swap", "param": "t0",
                 "origin": "https://example.com"},
                {"route": "/api/search", "param": "query",
                 "origin": "https://other.example.com"},
            ],
        }
        candidates = sqli_candidates(surface)
        self.assertEqual({(c["url"], c["param"]) for c in candidates}, {
            ("https://example.com/swap", "t0"),
            ("https://other.example.com/api/search", "query"),
        })
