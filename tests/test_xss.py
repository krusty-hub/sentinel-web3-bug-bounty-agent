import unittest
from urllib.parse import parse_qs, urlparse

from sentinel.scope import ScopeViolation
from sentinel.xss import (ReflectedXssTester, classify_reflection,
                          extract_dom_xss_surface, extract_html_surface)


class FakeResponse:
    def __init__(self, body, status=200, headers=None):
        self.body = body.encode()
        self.status = status
        self.headers = headers or {"Content-Type": "text/html"}
        self.url = ""

    @property
    def text(self):
        return self.body.decode()


class FakeClient:
    def __init__(self, mode):
        self.mode = mode
        self.requests = []

    def request(self, method, url, headers=None):
        self.requests.append(url)
        value = parse_qs(urlparse(url).query)["q"][0]
        if self.mode == "raw":
            body = f"<html><body>Results for {value}</body></html>"
        elif self.mode == "escaped":
            body = "<html><body>" + value.replace("<", "&lt;").replace(
                ">", "&gt;") + "</body></html>"
        elif self.mode == "script_escaped":
            body = "<html><script>var q = '" + value.replace(
                "<", "\\u003c") + "';</script></html>"
        else:
            body = "<html><body>no reflection</body></html>"
        return FakeResponse(body)


class FakeScope:
    def is_url_in_scope(self, url):
        return "example.com" in url


class XssTests(unittest.TestCase):
    def test_dom_sink_with_source(self):
        surface = extract_dom_xss_surface(
            "const q = new URLSearchParams(location.search).get('q');"
            "el.innerHTML = q;", "app.js")
        self.assertEqual(surface["sinks"][0]["kind"], "innerHTML")
        self.assertGreaterEqual(surface["sinks"][0]["confidence"], 0.65)

    def test_dom_sink_sanitized_lower_confidence(self):
        surface = extract_dom_xss_surface(
            "el.innerHTML = DOMPurify.sanitize(location.hash);", "app.js")
        self.assertTrue(surface["sinks"][0]["sanitizer_nearby"])
        self.assertLess(surface["sinks"][0]["confidence"], 0.45)

    def test_html_surface_candidates_and_scripts(self):
        page = extract_html_surface(
            '<script src="/app.js"></script><a href="/search?q=x">s</a>'
            '<form action="/find"><input name="term"></form>',
            "https://example.com/")
        self.assertIn("https://example.com/app.js", page["scripts"])
        params = {(c["url"], c["param"]) for c in page["xss_candidates"]}
        self.assertIn(("https://example.com/search?q=x", "q"), params)
        self.assertIn(("https://example.com/find", "term"), params)

    def test_reflected_raw_comment_confirmed(self):
        tester = ReflectedXssTester(FakeClient("raw"), FakeScope(), True)
        result = tester.test("https://example.com/search", "q")
        self.assertEqual(result["verdict"], "confirmed")
        self.assertEqual(result["finding"]["cwe"], "CWE-79")

    def test_reflected_escaped_not_confirmed(self):
        tester = ReflectedXssTester(FakeClient("escaped"), FakeScope(), True)
        result = tester.test("https://example.com/search", "q")
        self.assertNotEqual(result["verdict"], "confirmed")
        self.assertFalse(
            result["evidence"]["classification"]["executable_context"])

    def test_no_reflection_not_vulnerable(self):
        tester = ReflectedXssTester(FakeClient("none"), FakeScope(), True)
        result = tester.test("https://example.com/search", "q")
        self.assertEqual(result["verdict"], "not_vulnerable")

    def test_authorization_and_scope_gates(self):
        tester = ReflectedXssTester(FakeClient("raw"), FakeScope(), False)
        with self.assertRaises(PermissionError):
            tester.test("https://example.com/search", "q")
        tester = ReflectedXssTester(FakeClient("raw"), FakeScope(), True)
        with self.assertRaises(ScopeViolation):
            tester.test("https://other.example/search", "q")

    def test_classify_plain_reflection_not_executable(self):
        result = classify_reflection(
            "<html>sentinelxssabc</html>", "sentinelxssabc",
            "<!--sentinelxssabc-->")
        self.assertTrue(result["reflected"])
        self.assertFalse(result["executable_context"])


if __name__ == "__main__":
    unittest.main()


class TransportTests(unittest.TestCase):
    def test_incomplete_read_returns_partial_body(self):
        import http.client
        from unittest.mock import patch
        from sentinel.http_client import UrllibTransport

        class Stream:
            status = 200
            headers = {}

            def read(self):
                raise http.client.IncompleteRead(b"partial", 100)

            def geturl(self):
                return "https://example.com/"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with patch("urllib.request.urlopen", return_value=Stream()):
            response = UrllibTransport()(
                "GET", "https://example.com/", {}, None, 5)
        self.assertEqual(response.body, b"partial")


class AgentScopeFilterTests(unittest.TestCase):
    def test_out_of_scope_candidate_skipped_not_crash(self):
        from sentinel.agents import EngagementContext, Web2HunterAgent
        from sentinel.scope import Scope
        from sentinel.tig import TIG
        scope = Scope(name="t", domains=["example.com"])
        with TIG(":memory:") as tig:
            ctx = EngagementContext(
                scope=scope, tig=tig,
                inputs={"authorized_active": True, "xss_checks": True},
                http=FakeClient("none"))
            surface = {"xss_candidates": [
                {"url": "https://other.example/search", "param": "q",
                 "source": "link"}], "web_pages": [], "params": []}
            results = Web2HunterAgent()._xss(ctx, [], surface)
        self.assertEqual(results[0]["evidence"]["skipped"],
                         "candidate out of scope")


class TransportErrorTests(unittest.TestCase):
    def test_disconnect_is_inconclusive_and_stops_host(self):
        class Boom:
            def request(self, method, url, headers=None):
                raise ConnectionResetError("closed")
        tester = ReflectedXssTester(Boom(), FakeScope(), True)
        result = tester.test("https://example.com/search", "q")
        self.assertEqual(result["verdict"], "inconclusive")
        second = tester.test("https://example.com/search", "q")
        self.assertIn("skipped", second["evidence"])
        self.assertEqual(tester.request_count, 1)


class MapperPrecisionTests(unittest.TestCase):
    def test_minified_ternary_not_query_params(self):
        from sentinel.mapper import extract_js_surface
        surface = extract_js_surface(
            "const x=a?b=c:d; fetch('/api/search?query=1');"
            "const u=\"https://example.com/?address=1\";")
        self.assertIn("query", surface["params"])
        self.assertIn("address", surface["params"])
        self.assertNotIn("b", surface["params"])
