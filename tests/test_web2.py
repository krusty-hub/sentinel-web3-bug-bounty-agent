import json
import unittest
import urllib.error
import urllib.request

from sentinel import auth_checks
from sentinel.jwt_toolkit import (
    alg_confusion_token, analyze_jwt, b64url_decode, b64url_encode, decode_jwt,
    hs256_sign, make_none_token, tamper_claims, verify_hs256,
)
from sentinel.scope import ScopeViolation
from sentinel.web2 import (
    BolaTester, BflaTester, CloudStorageChecker, CorsTester, DebugPathChecker,
    EndpointSpec, EnvLeakageClassifier, InjectionTester, Session,
    SupabaseFirebaseClassifier,
)
from tests.fixture_server import start_fixture_server


class FakeResponse:
    def __init__(self, status, headers, body, url):
        self.status, self.headers, self.body, self.url = status, headers, body, url

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)


class UrllibClient:
    """Small real client with the assumed HttpClient interface."""

    def __init__(self):
        self.capture = []

    def request(self, method, url, headers=None, body=None, scope_exempt=False):
        self.capture.append((method, url))
        req = urllib.request.Request(url, data=body, method=method,
                                     headers=dict(headers or {}))
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return FakeResponse(resp.status, dict(resp.headers), resp.read(), url)
        except urllib.error.HTTPError as exc:
            return FakeResponse(exc.code, dict(exc.headers or {}), exc.read(), url)

    def get(self, url, headers=None, body=None):
        return self.request("GET", url, headers, body)

    def post(self, url, headers=None, body=None):
        return self.request("POST", url, headers, body)

    def head(self, url, headers=None, body=None):
        return self.request("HEAD", url, headers, body)


class FakeScope:
    """Permissive for 127.0.0.1 only (real Scope domain regex rejects IPs)."""

    def __init__(self, allow=True):
        self.allow = allow

    def is_url_in_scope(self, url):
        return self.allow and "127.0.0.1" in url

    is_domain_in_scope = is_url_in_scope


SESSION_A = Session("alice", headers={"Authorization": "Bearer token-user-a"})
SESSION_B = Session("bob", headers={"Authorization": "Bearer token-user-b"})


class JwtTests(unittest.TestCase):
    def test_b64url_round_trip(self):
        self.assertEqual(b64url_decode(b64url_encode(b"\xfb\xff hello?")), b"\xfb\xff hello?")

    def test_hs256_sign_and_verify(self):
        token = hs256_sign({"sub": "1", "exp": 9999999999}, "operator-secret")
        self.assertTrue(verify_hs256(token, "operator-secret"))
        self.assertFalse(verify_hs256(token, "wrong"))
        header, payload, _sig = decode_jwt(token)
        self.assertEqual((header["alg"], payload["sub"]), ("HS256", "1"))

    def test_none_token_and_analysis(self):
        token = make_none_token({"sub": "1", "password": "x"})
        self.assertTrue(token.endswith("."))
        codes = {f["code"] for f in analyze_jwt(token)}
        self.assertTrue({"none_alg", "missing_exp", "sensitive_claim"} <= codes)

    def test_tamper_keeps_alg_breaks_signature(self):
        token = hs256_sign({"sub": "1", "role": "user"}, "s3cret")
        tampered = tamper_claims(token, {"role": "admin"})
        self.assertEqual(decode_jwt(tampered)[0]["alg"], "HS256")
        self.assertEqual(decode_jwt(tampered)[1]["role"], "admin")
        self.assertFalse(verify_hs256(tampered, "s3cret"))

    def test_alg_confusion_uses_public_key_bytes(self):
        pem = b"-----BEGIN PUBLIC KEY-----\nFAKEFIXTURE\n-----END PUBLIC KEY-----\n"
        token = alg_confusion_token({"sub": "1"}, pem)
        self.assertTrue(verify_hs256(token, pem))

    def test_analyze_kid_and_jku(self):
        token = hs256_sign({"sub": "1"}, "k",
                           header={"kid": "../../etc/passwd", "jku": "https://evil.example/k"})
        codes = {f["code"] for f in analyze_jwt(token)}
        self.assertTrue({"kid_injection_chars", "jku_present"} <= codes)


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.client = UrllibClient()
        self.scope = FakeScope()

    def test_refusal_without_authorized(self):
        with start_fixture_server() as base:
            tester = BolaTester(self.client, self.scope, SESSION_A, SESSION_B, [1])
            with self.assertRaises(PermissionError):
                tester.run(base, [EndpointSpec(path_template="/api/users/{id}")])
            with self.assertRaises(PermissionError):
                CorsTester(self.client, self.scope).run(base)
            with self.assertRaises(PermissionError):
                DebugPathChecker(self.client, self.scope).run(base)
            self.assertEqual(self.client.capture, [])

    def test_scope_refusal(self):
        with start_fixture_server() as base:
            tester = BolaTester(self.client, FakeScope(allow=False),
                                SESSION_A, SESSION_B, [1])
            with self.assertRaises(ScopeViolation):
                tester.run(base, [EndpointSpec(path_template="/api/users/{id}")],
                           authorized=True)
            self.assertEqual(self.client.capture, [])

    def test_bola_confirmed(self):
        with start_fixture_server() as base:
            results = BolaTester(self.client, self.scope, SESSION_A, SESSION_B, [1]).run(
                base, [EndpointSpec(path_template="/api/users/{id}",
                                    owner_marker="alice@example.test")], authorized=True)
            self.assertEqual(results[0].verdict, "confirmed")
            self.assertEqual(results[0].evidence["response"]["status"], 200)
            self.assertIsNotNone(results[0].finding)

    def test_bfla_confirmed(self):
        with start_fixture_server() as base:
            results = BflaTester(self.client, self.scope, SESSION_B).run(
                base, [EndpointSpec(path_template="/api/admin", kind="bfla")],
                authorized=True)
            self.assertEqual(results[0].verdict, "confirmed")

    def test_cors_reflection_and_null(self):
        with start_fixture_server() as base:
            results = CorsTester(self.client, self.scope).run(base, authorized=True)
            self.assertEqual([r.verdict for r in results], ["confirmed", "confirmed"])
            self.assertTrue(all(r.evidence["allow_credentials"] for r in results))

    def test_debug_paths_env_redacted_and_graphql(self):
        with start_fixture_server() as base:
            results = DebugPathChecker(self.client, self.scope).run(
                base, authorized=True, paths=["/.env", "/graphql", "/admin"])
            by_path = {r.endpoint.rsplit("/", 1)[-1]: r for r in results}
            self.assertEqual(by_path[".env"].verdict, "confirmed")
            excerpt = by_path[".env"].evidence["response"]["body_excerpt"]
            self.assertNotIn("fixture-secret-value-123456", excerpt)
            self.assertIn("***", excerpt)
            self.assertEqual(by_path["graphql"].verdict, "confirmed")

    def test_sqli_differential(self):
        with start_fixture_server() as base:
            result = InjectionTester(self.client, self.scope).sqli_differential(
                base + "/api/search", param="q", authorized=True,
                include_time_probe=False)
            self.assertEqual(result.verdict, "confirmed")
            self.assertTrue(result.evidence["error_differential"])

    def test_stored_marker(self):
        with start_fixture_server() as base:
            result = InjectionTester(self.client, self.scope, SESSION_A).stored_xss_marker(
                "/api/comments", "/api/comments", authorized=True, base_url=base)
            self.assertEqual(result.verdict, "confirmed")
            self.assertTrue(result.evidence["reflected_unescaped"])

    def test_ssrf_canary_inconclusive_without_canary_logs(self):
        with start_fixture_server() as base:
            result = InjectionTester(self.client, self.scope).ssrf_canary(
                base + "/api/search?q={url}", "https://canary.example/hook",
                authorized=True)
            self.assertEqual(result.verdict, "inconclusive")
            self.assertIn("canary logs", result.evidence["note"])

    def test_logout_invalidation_broken(self):
        with start_fixture_server() as base:
            result = auth_checks.logout_invalidation(
                self.client, self.scope, SESSION_A, base + "/logout",
                base + "/api/me", authorized=True)
            self.assertEqual(result.verdict, "confirmed")
            with self.assertRaises(PermissionError):
                auth_checks.logout_invalidation(
                    self.client, self.scope, SESSION_A, base + "/logout", base + "/api/me")


class OfflineTests(unittest.TestCase):
    def test_cloud_permutations_and_allowed_hosts_gate(self):
        urls = CloudStorageChecker.permutations("acme")
        self.assertTrue(any("acme.s3.amazonaws.com" in u for u in urls))
        self.assertTrue(any("storage.googleapis.com/acme" in u for u in urls))
        self.assertTrue(any("acme.blob.core.windows.net" in u for u in urls))
        checker = CloudStorageChecker(UrllibClient())
        with self.assertRaises(PermissionError):
            checker.check(["acme"], authorized=True)  # no allowed_hosts
        with self.assertRaises(PermissionError):
            checker.check(["acme"], allowed_hosts=["acme.s3.amazonaws.com"])

    def test_cloud_check_only_allowed_hosts_head(self):
        class HeadClient:
            def __init__(self):
                self.calls = []

            def request(self, method, url, headers=None, body=None):
                self.calls.append((method, url))
                return FakeResponse(200, {}, b"", url)

        client = HeadClient()
        results = CloudStorageChecker(client).check(
            ["acme"], authorized=True, allowed_hosts=["acme.s3.amazonaws.com"])
        self.assertEqual(client.calls, [("HEAD", "https://acme.s3.amazonaws.com/")])
        self.assertEqual(results[0].verdict, "confirmed")

    def test_supabase_firebase_classify(self):
        classifier = SupabaseFirebaseClassifier()
        anon = hs256_sign({"role": "anon"}, "k")
        service = hs256_sign({"role": "service_role"}, "k")
        self.assertEqual(classifier.classify("https://x.supabase.co", anon)["key_role"], "anon")
        bad = classifier.classify("https://x.supabase.co", service)
        self.assertEqual(bad["verdict"], "confirmed")
        fb = classifier.classify("https://demo.firebaseio.com")
        self.assertEqual(fb["provider"], "firebase")
        self.assertIn("/.settings/rules.json", fb["read_only_probes"][0])

    def test_env_leakage_prefix_rules(self):
        js = ('const a = { VITE_API_URL: "https://api.example.com", '
              'NEXT_PUBLIC_SECRET_KEY: "supersecretvalue123", '
              'REACT_APP_ANON_KEY: "anonvalue123456" };\n'
              'const stripe = "sk_" + "live_1234567890abcdefghij";')
        hits = EnvLeakageClassifier.classify_env_vars(js)
        by_name = {h["name"]: h for h in hits}
        self.assertEqual(by_name["VITE_API_URL"]["classification"], "public")
        self.assertEqual(by_name["NEXT_PUBLIC_SECRET_KEY"]["classification"], "secret")
        self.assertTrue(any(h["classification"] == "secret" for h in hits))
        self.assertNotIn("supersecretvalue123", json.dumps(hits))

    def test_race_harness_counts(self):
        tester = InjectionTester(UrllibClient(), FakeScope())
        with self.assertRaises(PermissionError):
            tester.race_harness(lambda i: True, n=3)
        outcome = tester.race_harness(lambda i: i < 2, n=5, authorized=True)
        self.assertEqual((outcome["successes"], outcome["failures"]), (2, 3))

    def test_business_logic_planner(self):
        cases = InjectionTester.business_logic_checks({"amount": 10})
        labels = {c["case"] for c in cases}
        self.assertTrue({"negative", "zero", "huge"} <= labels)

    def test_reset_token_entropy(self):
        weak = auth_checks.reset_token_entropy(["123456", "123457", "123458"])
        self.assertEqual(weak["verdict"], "weak")
        strong = auth_checks.reset_token_entropy(
            ["aB3dEf7hJkLmNoPqRsTuVwXyZ0123456789abcd",
             "ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210wxyz"])
        self.assertEqual(strong["verdict"], "ok")
        self.assertGreater(strong["estimated_bits_per_token"], 64)

    def test_oauth_validation(self):
        good = auth_checks.oauth_validation(
            "https://idp.example.com/authorize?response_type=code&client_id=x"
            "&redirect_uri=https://app.example.com/cb&state=0123456789abcdef0123"
            "&code_challenge=abc&code_challenge_method=S256")
        self.assertEqual(good["findings"], [])
        self.assertTrue(good["redirect_uri_planner"])
        bad = auth_checks.oauth_validation(
            "https://idp.example.com/authorize?response_type=token"
            "&redirect_uri=http://app.example.com/cb")
        self.assertTrue(any("state" in f for f in bad["findings"]))

    def test_siwe_parse_and_validate(self):
        message = (
            "app.example.com wants you to sign in with your Ethereum account:\n"
            "0x1234567890AbcdEF1234567890aBcdef12345678\n\n"
            "Sign in to the app.\n\n"
            "URI: https://app.example.com\nVersion: 1\nChain ID: 1\n"
            "Nonce: abcdef123456\nIssued At: 2026-01-01T00:00:00Z\n"
            "Expiration Time: 2999-01-01T00:00:00Z")
        fields = auth_checks.parse_siwe_message(message)
        self.assertEqual(fields["domain"], "app.example.com")
        self.assertEqual(fields["chain_id"], 1)
        ok = auth_checks.validate_siwe(message, "app.example.com", nonce_seen=set())
        self.assertTrue(ok["valid"], ok["errors"])
        self.assertFalse(ok["signature_verified"])
        replay = auth_checks.validate_siwe(message, "app.example.com",
                                           nonce_seen={"abcdef123456"})
        self.assertFalse(replay["valid"])
        wrong_domain = auth_checks.validate_siwe(message, "evil.example.com")
        self.assertFalse(wrong_domain["valid"])

    def test_session_fixation(self):
        self.assertEqual(auth_checks.session_fixation_check()["verdict"], "inconclusive")
        self.assertEqual(auth_checks.session_fixation_check("abc", "abc")["verdict"],
                         "confirmed")
        self.assertEqual(auth_checks.session_fixation_check("abc", "xyz")["verdict"],
                         "not_vulnerable")


if __name__ == "__main__":
    unittest.main()
