"""WEB2 hunter layer: authorized, scope-gated active checks.

Safety contract for every engine in this module:
- Active requests require authorized=True explicitly (constructor or call),
  otherwise PermissionError is raised before any request is sent.
- Every target URL is checked against the injected scope object
  (scope.is_url_in_scope, falling back to is_domain_in_scope), otherwise
  ScopeViolation is raised. Cloud storage is the one exception: there the
  operator-supplied allowed_hosts list is the scope gate.
- Only operator-supplied sessions are used. Discovered credentials are
  never used, and evidence excerpts are redacted and truncated.
- Benign markers only: no destructive payloads, no data exfiltration.
- Rate limiting is delegated to the injected client (any object with
  request/get/post/head returning status/headers/body/text/json).
"""

from __future__ import annotations

import json
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

from .jwt_toolkit import decode_jwt
from .scope import ScopeViolation
from .secrets import classify_bundle, redact

VERDICTS = ("confirmed", "not_vulnerable", "inconclusive")
DEBUG_PATHS = ("/.env", "/.git/HEAD", "/debug", "/admin", "/internal",
               "/_debug", "/actuator/env", "/swagger", "/graphql")
_EVIL_ORIGIN = "https://sentinel-canary.example"


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class Session:
    """An operator-supplied session. Never populated from discoveries."""
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    def request_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = dict(self.headers)
        if self.cookies and not any(k.lower() == "cookie" for k in headers):
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if extra:
            headers.update(extra)
        return headers


@dataclass
class EndpointSpec:
    method: str = "GET"
    path_template: str = "/"
    kind: str = "bola"  # bola | bfla
    expected_status_for_other: int = 403
    owner_marker: str | None = None

    def path_for(self, resource_id: Any = None) -> str:
        if resource_id is None:
            return self.path_template
        return self.path_template.replace("{id}", quote(str(resource_id), safe=""))


@dataclass
class TestResult:
    test: str
    endpoint: str
    verdict: str
    evidence: dict[str, Any] = field(default_factory=dict)
    finding: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise ValueError(f"unknown verdict: {self.verdict!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

def _require_authorized(authorized: bool | None, default: bool = False) -> None:
    effective = default if authorized is None else authorized
    if effective is not True:
        raise PermissionError(
            "active WEB2 tests require authorized=True explicitly; refusing to send requests")


def _require_scope(scope: Any, url: str) -> None:
    if scope is None:
        raise ScopeViolation(f"no scope supplied; refusing out-of-scope check for {url!r}")
    checker = getattr(scope, "is_url_in_scope", None) or getattr(scope, "is_domain_in_scope", None)
    if checker is None:
        raise ScopeViolation("scope object has no is_url_in_scope/is_domain_in_scope")
    if not checker(url):
        raise ScopeViolation(f"url out of scope: {url!r}")


def _join(base_url: str, path: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    return base_url.rstrip("/") + "/" + path.lstrip("/")


_SECRET_VALUE_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|PRIVATE|DATABASE_URL|DSN)[A-Z0-9_]*\s*[:=]\s*)(\S+)")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]+")
_KNOWN_SECRET_RE = re.compile(
    r"\b(?:sk_live|sk_test|gh[pousr]|xox[baprs])[_-][A-Za-z0-9\-]{8,}\b"
    r"|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")


def redact_text(text: str, limit: int = 500) -> str:
    """Redact secret-looking values, then truncate for evidence."""
    out = _SECRET_VALUE_RE.sub(r"\1***", text or "")
    out = _BEARER_RE.sub("Bearer ***", out)
    out = _KNOWN_SECRET_RE.sub("***", out)
    return out[:limit]


def _resp_text(resp: Any) -> str:
    text = getattr(resp, "text", None)
    if callable(text):
        text = text()
    if isinstance(text, str):
        return text
    body = getattr(resp, "body", b"") or b""
    if isinstance(body, bytes):
        return body.decode("utf-8", "replace")
    return str(body)


def _resp_headers(resp: Any) -> dict[str, str]:
    headers = getattr(resp, "headers", {}) or {}
    try:
        items = headers.items()
    except AttributeError:
        items = headers
    return {str(k).lower(): str(v) for k, v in items}


def _evidence(method: str, url: str, resp: Any, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "request": {"method": method, "url": url},
        "response": {"status": int(getattr(resp, "status", 0)),
                     "body_excerpt": redact_text(_resp_text(resp))},
    }
    if extra:
        ev.update(extra)
    return ev


def _finding(title: str, severity: str, cwe: str, component: str, root_cause: str,
             remediation: str) -> dict[str, Any]:
    return {"title": title, "severity": severity, "cwe": cwe, "component": component,
            "root_cause": root_cause, "remediation": remediation, "detector": "web2"}


def _call(client: Any, method: str, url: str, headers: dict[str, str] | None = None,
          body: bytes | str | None = None) -> Any:
    """Call the injected client. Rate limiting lives in that client."""
    method = method.upper()
    request = getattr(client, "request", None)
    if callable(request):
        try:
            return request(method, url, headers=headers, body=body)
        except TypeError:
            return request(method, url, headers or {}, body)
    fn = getattr(client, method.lower(), None)
    if not callable(fn):
        raise TypeError(f"client has no request/{method.lower()} method")
    try:
        return fn(url, headers=headers, body=body)
    except TypeError:
        return fn(url, headers or {})


def _session_headers(session: Session | None, extra: dict[str, str] | None = None) -> dict[str, str]:
    if session is None:
        return dict(extra or {})
    return session.request_headers(extra)


# --------------------------------------------------------------------------
# BOLA / BFLA
# --------------------------------------------------------------------------

class BolaTester:
    """Session B reads session A's resources; 2xx plus owner data confirms."""

    def __init__(self, client: Any, scope: Any, session_a: Session, session_b: Session,
                 resource_ids_a: list[Any], authorized: bool = False,
                 owner_markers: dict[Any, str] | list[str] | None = None) -> None:
        self.client, self.scope = client, scope
        self.session_a, self.session_b = session_a, session_b
        self.resource_ids_a = list(resource_ids_a)
        self.authorized = authorized
        self.owner_markers = owner_markers

    def _markers(self, endpoint: EndpointSpec, resource_id: Any) -> list[str]:
        markers = [str(resource_id)]
        if endpoint.owner_marker:
            markers.append(endpoint.owner_marker)
        if isinstance(self.owner_markers, dict) and resource_id in self.owner_markers:
            markers.append(str(self.owner_markers[resource_id]))
        elif isinstance(self.owner_markers, list):
            markers.extend(str(m) for m in self.owner_markers)
        return markers

    def run(self, base_url: str, endpoints: list[EndpointSpec],
            authorized: bool | None = None) -> list[TestResult]:
        _require_authorized(authorized, self.authorized)
        results: list[TestResult] = []
        for endpoint in endpoints:
            for resource_id in self.resource_ids_a:
                url = _join(base_url, endpoint.path_for(resource_id))
                _require_scope(self.scope, url)
                baseline = _call(self.client, endpoint.method, url,
                                 _session_headers(self.session_a))
                resp = _call(self.client, endpoint.method, url,
                             _session_headers(self.session_b))
                status, body = int(resp.status), _resp_text(resp)
                markers = self._markers(endpoint, resource_id)
                marker_hit = next((m for m in markers if m and m in body), None)
                same_as_owner = bool(body) and body == _resp_text(baseline)
                evidence = _evidence(endpoint.method, url, resp, {
                    "session": self.session_b.name, "resource_id": str(resource_id),
                    "owner_baseline_status": int(baseline.status),
                    "owner_marker_matched": marker_hit, "same_body_as_owner": same_as_owner})
                if 200 <= status < 300 and (marker_hit or same_as_owner):
                    verdict, finding = "confirmed", _finding(
                        "Broken object level authorization (BOLA)", "high", "CWE-639",
                        url, "Another user's session can read this resource by id.",
                        "Enforce per-object ownership checks on every request.")
                elif status in (401, 403, 404) or status == endpoint.expected_status_for_other:
                    verdict, finding = "not_vulnerable", None
                else:
                    verdict, finding = "inconclusive", None
                results.append(TestResult("bola", url, verdict, evidence, finding))
        return results


class BflaTester:
    """Low-privilege session hits admin/function endpoints."""

    def __init__(self, client: Any, scope: Any, low_session: Session,
                 admin_endpoints: list[EndpointSpec] | None = None,
                 authorized: bool = False) -> None:
        self.client, self.scope, self.low_session = client, scope, low_session
        self.admin_endpoints = list(admin_endpoints or [])
        self.authorized = authorized

    def run(self, base_url: str, endpoints: list[EndpointSpec] | None = None,
            authorized: bool | None = None) -> list[TestResult]:
        _require_authorized(authorized, self.authorized)
        results = []
        for endpoint in (endpoints if endpoints is not None else self.admin_endpoints):
            url = _join(base_url, endpoint.path_for())
            _require_scope(self.scope, url)
            resp = _call(self.client, endpoint.method, url, _session_headers(self.low_session))
            status, body = int(resp.status), _resp_text(resp)
            looks_like_login = "login" in body.lower() and status in (200, 302)
            evidence = _evidence(endpoint.method, url, resp, {"session": self.low_session.name})
            if 200 <= status < 300 and not looks_like_login:
                verdict, finding = "confirmed", _finding(
                    "Broken function level authorization (BFLA)", "high", "CWE-862",
                    url, "Low-privilege session reached an admin/function endpoint.",
                    "Enforce role checks server-side on every admin function.")
            elif status in (401, 403, 404) or looks_like_login:
                verdict, finding = "not_vulnerable", None
            else:
                verdict, finding = "inconclusive", None
            results.append(TestResult("bfla", url, verdict, evidence, finding))
        return results


# --------------------------------------------------------------------------
# CORS
# --------------------------------------------------------------------------

class CorsTester:
    def __init__(self, client: Any, scope: Any, session: Session | None = None,
                 authorized: bool = False) -> None:
        self.client, self.scope, self.session, self.authorized = client, scope, session, authorized

    def run(self, base_url: str, path: str = "/", authorized: bool | None = None,
            origins: list[str] | None = None) -> list[TestResult]:
        _require_authorized(authorized, self.authorized)
        url = _join(base_url, path)
        _require_scope(self.scope, url)
        results = []
        for origin in (origins or [_EVIL_ORIGIN, "null"]):
            resp = _call(self.client, "GET", url,
                         _session_headers(self.session, {"Origin": origin}))
            headers = _resp_headers(resp)
            acao = headers.get("access-control-allow-origin", "")
            credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
            evidence = _evidence("GET", url, resp, {
                "origin_sent": origin, "allow_origin": acao,
                "allow_credentials": credentials})
            reflected = acao == origin
            wildcard_creds = acao == "*" and credentials
            if (reflected and credentials) or wildcard_creds or (origin == "null" and reflected):
                verdict, finding = "confirmed", _finding(
                    "Permissive CORS policy", "medium", "CWE-942", url,
                    f"Origin {origin!r} is allowed"
                    + (" with credentials." if credentials else "."),
                    "Allowlist trusted origins; never reflect arbitrary or null origins "
                    "with credentials.")
            elif acao in ("", "*") and not credentials:
                verdict, finding = "not_vulnerable", None
            elif reflected and not credentials:
                verdict, finding = "inconclusive", None
            else:
                verdict, finding = "not_vulnerable", None
            results.append(TestResult("cors", url, verdict, evidence, finding))
        return results

    check = run


# --------------------------------------------------------------------------
# Cloud storage
# --------------------------------------------------------------------------

class CloudStorageChecker:
    """HEAD-only bucket checks, gated on an explicit allowed_hosts list."""

    def __init__(self, client: Any, scope: Any = None,
                 allowed_hosts: list[str] | None = None, authorized: bool = False) -> None:
        self.client, self.scope = client, scope
        self.allowed_hosts = [h.lower() for h in (allowed_hosts or [])]
        self.authorized = authorized

    @staticmethod
    def permutations(name: str) -> list[str]:
        slug = re.sub(r"[^a-z0-9.\-]", "-", name.strip().lower()).strip("-.")
        if not slug:
            raise ValueError("name must not be empty")
        return [
            f"https://{slug}.s3.amazonaws.com/",
            f"https://{slug}.s3.us-east-1.amazonaws.com/",
            f"https://s3.amazonaws.com/{slug}",
            f"https://storage.googleapis.com/{slug}",
            f"https://{slug}.storage.googleapis.com/",
            f"https://{slug}.blob.core.windows.net/",
        ]

    def check(self, names: list[str], authorized: bool | None = None,
              allowed_hosts: list[str] | None = None) -> list[TestResult]:
        _require_authorized(authorized, self.authorized)
        allowed = [h.lower() for h in (allowed_hosts if allowed_hosts is not None
                                       else self.allowed_hosts)]
        if not allowed:
            raise PermissionError(
                "cloud storage checks require operator-listed allowed_hosts; refusing")
        results = []
        for name in names:
            for url in self.permutations(name):
                host = (urlparse(url).hostname or "").lower()
                if host not in allowed:
                    continue  # not operator-listed: never requested
                resp = _call(self.client, "HEAD", url, {})
                status = int(resp.status)
                evidence = _evidence("HEAD", url, resp, {"host": host})
                if status == 200:
                    verdict, finding = "confirmed", _finding(
                        "Publicly readable cloud storage bucket", "high", "CWE-732", url,
                        "Bucket responds 200 to an unauthenticated HEAD request.",
                        "Make the bucket private and audit its policy/ACLs.")
                elif status in (401, 403):
                    verdict, finding = "inconclusive", None  # exists, not public
                    evidence["note"] = "bucket may exist but is not publicly readable"
                else:
                    verdict, finding = "not_vulnerable", None
                results.append(TestResult("cloud_storage", url, verdict, evidence, finding))
        return results

    run = check


# --------------------------------------------------------------------------
# Supabase / Firebase classification (read-only)
# --------------------------------------------------------------------------

class SupabaseFirebaseClassifier:
    def __init__(self, client: Any = None, scope: Any = None,
                 authorized: bool = False) -> None:
        self.client, self.scope, self.authorized = client, scope, authorized

    @staticmethod
    def firebase_rules_probe_url(url: str) -> str:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        return f"{parsed.scheme}://{parsed.netloc}/.settings/rules.json"

    @staticmethod
    def firebase_data_probe_url(url: str) -> str:
        parsed = urlparse(url if "://" in url else f"https://{url}")
        return f"{parsed.scheme}://{parsed.netloc}/.json?shallow=true"

    def classify(self, url: str, publishable_key: str | None = None) -> dict[str, Any]:
        """Offline classification. No request is sent."""
        host = (urlparse(url if "://" in url else f"https://{url}").hostname or "").lower()
        provider = ("supabase" if host.endswith(".supabase.co") else
                    "firebase" if host.endswith((".firebaseio.com", ".firebasedatabase.app"))
                    or "firestore.googleapis.com" in host else "unknown")
        role, key_findings = None, []
        if publishable_key:
            try:
                _header, payload, _sig = decode_jwt(publishable_key.strip())
                role = payload.get("role") or payload.get("aud")
            except ValueError:
                key_findings.append("publishable key is not a JWT; role unknown")
        verdict, finding = "inconclusive", None
        if role == "service_role":
            verdict, finding = "confirmed", _finding(
                "Supabase service_role key exposed to client", "critical", "CWE-798", url,
                "A service_role key bypasses row level security and must never ship "
                "to a browser.", "Rotate the key and use the anon key with RLS policies.")
            key_findings.append("service_role key must never be client exposed")
        elif role == "anon":
            key_findings.append("anon key is publishable; safety depends on RLS policies")
        result: dict[str, Any] = {
            "provider": provider, "url": url, "host": host, "key_role": role,
            "verdict": verdict, "findings": key_findings, "finding": finding,
            "read_only_probes": [],
        }
        if provider == "firebase":
            result["read_only_probes"] = [self.firebase_rules_probe_url(url),
                                          self.firebase_data_probe_url(url)]
        elif provider == "supabase":
            result["read_only_probes"] = [_join(url, "/rest/v1/")]
        return result

    def probe(self, url: str, publishable_key: str | None = None,
              authorized: bool | None = None) -> TestResult:
        """One read-only GET the operator authorizes. Never writes."""
        _require_authorized(authorized, self.authorized)
        if self.client is None:
            raise ValueError("probe requires an injected client")
        info = self.classify(url, publishable_key)
        probes = info["read_only_probes"]
        if not probes:
            return TestResult("supabase_firebase", url, "inconclusive",
                              {"classification": {k: v for k, v in info.items()
                                                  if k != "finding"}})
        probe_url = probes[-1] if info["provider"] == "firebase" else probes[0]
        _require_scope(self.scope, probe_url)
        headers = {}
        if publishable_key:
            headers = {"apikey": publishable_key,
                       "Authorization": f"Bearer {publishable_key}"}
        resp = _call(self.client, "GET", probe_url, headers)
        status = int(resp.status)
        evidence = _evidence("GET", probe_url, resp,
                             {"provider": info["provider"], "key_role": info["key_role"]})
        if info["verdict"] == "confirmed":
            return TestResult("supabase_firebase", probe_url, "confirmed", evidence,
                              info["finding"])
        if status == 200 and info["provider"] == "firebase":
            return TestResult("supabase_firebase", probe_url, "confirmed", evidence, _finding(
                "Firebase database readable without auth", "high", "CWE-862", probe_url,
                "Unauthenticated read returned data; rules appear open.",
                "Require auth in Realtime Database / Firestore rules."))
        verdict = "not_vulnerable" if status in (401, 403) else "inconclusive"
        return TestResult("supabase_firebase", probe_url, verdict, evidence)


# --------------------------------------------------------------------------
# Debug / exposure paths
# --------------------------------------------------------------------------

_DEBUG_MARKERS: dict[str, tuple[str, ...]] = {
    "/.env": ("=", "secret", "password", "database_url", "api_key"),
    "/.git/HEAD": ("ref:",),
    "/debug": ("debug", "traceback", "stack"),
    "/admin": ("admin",),
    "/internal": ("internal",),
    "/_debug": ("debug",),
    "/actuator/env": ("propertysources", "activeprofiles"),
    "/swagger": ("swagger", "openapi"),
    "/graphql": ("__schema", "graphql", "introspection"),
}


class DebugPathChecker:
    def __init__(self, client: Any, scope: Any, session: Session | None = None,
                 authorized: bool = False, paths: tuple[str, ...] = DEBUG_PATHS) -> None:
        self.client, self.scope, self.session = client, scope, session
        self.authorized, self.paths = authorized, tuple(paths)

    def run(self, base_url: str, authorized: bool | None = None,
            paths: list[str] | tuple[str, ...] | None = None) -> list[TestResult]:
        _require_authorized(authorized, self.authorized)
        results = []
        for path in (paths if paths is not None else self.paths):
            url = _join(base_url, path)
            _require_scope(self.scope, url)
            resp = _call(self.client, "GET", url, _session_headers(self.session))
            status, body = int(resp.status), _resp_text(resp)
            markers = _DEBUG_MARKERS.get(path, ())
            hit = next((m for m in markers if m in body.lower()), None)
            # A bare "=" is too weak alone for /.env; require a named key too.
            if path == "/.env" and hit == "=":
                hit = next((m for m in markers[1:] if m in body.lower()), None)
            evidence = _evidence("GET", url, resp, {"marker_matched": hit})
            if status == 200 and hit:
                verdict, finding = "confirmed", _finding(
                    f"Exposed debug/config path {path}", "high", "CWE-200", url,
                    f"{path} returns 200 with exposure marker {hit!r} (evidence redacted).",
                    "Remove or authenticate this path in production.")
            elif status in (401, 403, 404):
                verdict, finding = "not_vulnerable", None
            else:
                verdict, finding = "inconclusive", None
            results.append(TestResult("debug_path", url, verdict, evidence, finding))
        return results

    check = run


# --------------------------------------------------------------------------
# Injection / SSRF / stored marker / race / business logic
# --------------------------------------------------------------------------

_SQL_ERROR_MARKERS = ("sql syntax", "syntax error", "mysql", "postgresql", "sqlite",
                      "ora-", "unclosed quotation", "odbc", "psql", "sqlstate")


class InjectionTester:
    def __init__(self, client: Any, scope: Any, session: Session | None = None,
                 authorized: bool = False) -> None:
        self.client, self.scope, self.session = client, scope, session
        self.authorized = authorized

    def _with_param(self, base_url: str, param: str, value: str) -> str:
        parsed = urlparse(base_url)
        query = [(k, v) for k, v in parse_qsl(parsed.query) if k != param]
        query.append((param, value))
        return urlunparse(parsed._replace(query=urlencode(query)))

    def sqli_differential(self, base_url: str, param: str = "q",
                          authorized: bool | None = None,
                          include_time_probe: bool = True,
                          time_threshold: float = 1.5) -> TestResult:
        """Benign differential probes only; nothing destructive is sent."""
        _require_authorized(authorized, self.authorized)
        probes = {
            "baseline": "sentinelbaseline",
            "quote": "sentinel'",
            "boolean_true": "sentinel' AND '1'='1",
            "boolean_false": "sentinel' AND '1'='2",
        }
        if include_time_probe:
            probes["time_delay"] = "sentinel' AND SLEEP(2)-- "
        evidence: dict[str, Any] = {"param": param, "probes": {}}
        bodies: dict[str, str] = {}
        for name, value in probes.items():
            url = self._with_param(base_url, param, value)
            _require_scope(self.scope, url)
            start = time.monotonic()
            resp = _call(self.client, "GET", url, _session_headers(self.session))
            elapsed = time.monotonic() - start
            bodies[name] = _resp_text(resp)
            evidence["probes"][name] = {
                "url": url, "status": int(resp.status), "elapsed_seconds": round(elapsed, 3),
                "body_excerpt": redact_text(bodies[name], 300),
                "sql_error": any(m in bodies[name].lower() for m in _SQL_ERROR_MARKERS),
            }
        baseline_error = evidence["probes"]["baseline"]["sql_error"]
        error_diff = (not baseline_error and any(
            evidence["probes"][n]["sql_error"] for n in ("quote", "boolean_true", "boolean_false")))
        boolean_diff = (bodies.get("boolean_true") != bodies.get("boolean_false")
                        and evidence["probes"]["boolean_true"]["status"]
                        == evidence["probes"]["boolean_false"]["status"])
        time_diff = bool(include_time_probe
                         and evidence["probes"]["time_delay"]["elapsed_seconds"] >= time_threshold
                         and evidence["probes"]["baseline"]["elapsed_seconds"] < time_threshold)
        evidence.update({"error_differential": error_diff,
                         "boolean_differential": boolean_diff,
                         "time_differential": time_diff})
        if error_diff or time_diff:
            verdict, finding = "confirmed", _finding(
                "SQL injection differential", "high", "CWE-89", base_url,
                "Benign quote/time probes changed SQL error or timing behaviour "
                "versus baseline.", "Use parameterized queries everywhere.")
        elif boolean_diff:
            verdict, finding = "inconclusive", None
            evidence["note"] = "boolean pair differed without SQL error; verify manually"
        else:
            verdict, finding = "not_vulnerable", None
        return TestResult("sqli_differential", base_url, verdict, evidence, finding)

    def ssrf_canary(self, url_template: str, canary_url: str,
                    authorized: bool | None = None) -> TestResult:
        """Ask the target to fetch an operator-supplied canary URL only."""
        _require_authorized(authorized, self.authorized)
        if not canary_url.startswith(("http://", "https://")):
            raise ValueError("canary_url must be an operator-supplied http(s) URL")
        if "{url}" in url_template:
            url = url_template.replace("{url}", quote(canary_url, safe=""))
        else:
            url = self._with_param(url_template, "url", canary_url)
        _require_scope(self.scope, url)
        resp = _call(self.client, "GET", url, _session_headers(self.session))
        body = _resp_text(resp)
        canary_host = urlparse(canary_url).hostname or ""
        reflected = canary_host in body or canary_url in body
        evidence = _evidence("GET", url, resp, {
            "canary_url": canary_url, "canary_reflected_in_body": reflected,
            "note": "confirm server-side fetch in the canary logs; body reflection alone "
                    "is not proof of SSRF"})
        if reflected:
            verdict, finding = "inconclusive", None
        else:
            verdict, finding = "inconclusive", None
        return TestResult("ssrf_canary", url, verdict, evidence, finding)

    def stored_xss_marker(self, post_endpoint: str, get_endpoint: str,
                          marker: str | None = None, authorized: bool | None = None,
                          base_url: str = "") -> TestResult:
        """Store a harmless unique marker (inert HTML comment), then read it back."""
        _require_authorized(authorized, self.authorized)
        token = marker or f"sentinel-marker-{uuid.uuid4().hex[:16]}"
        payload_text = f"<!-- {token} -->"
        post_url, get_url = _join(base_url, post_endpoint), _join(base_url, get_endpoint)
        _require_scope(self.scope, post_url)
        _require_scope(self.scope, get_url)
        body = json.dumps({"comment": payload_text, "body": payload_text, "text": payload_text})
        headers = _session_headers(self.session, {"Content-Type": "application/json"})
        post_resp = _call(self.client, "POST", post_url, headers, body.encode())
        get_resp = _call(self.client, "GET", get_url, _session_headers(self.session))
        get_body = _resp_text(get_resp)
        unescaped = payload_text in get_body
        escaped = token in get_body and not unescaped
        evidence = {
            "marker": token, "post": _evidence("POST", post_url, post_resp),
            "get": _evidence("GET", get_url, get_resp),
            "reflected_unescaped": unescaped, "reflected_escaped_only": escaped}
        if unescaped:
            verdict, finding = "confirmed", _finding(
                "Stored HTML injection (inert marker)", "medium", "CWE-79", get_url,
                "An inert HTML comment marker was stored and rendered unescaped; "
                "no script payload was used.",
                "Encode user content on output and sanitize stored HTML.")
        elif escaped or token not in get_body:
            verdict, finding = "not_vulnerable", None
        else:
            verdict, finding = "inconclusive", None
        return TestResult("stored_xss_marker", get_url, verdict, evidence, finding)

    def race_harness(self, fn: Callable[[int], Any], n: int = 10,
                     authorized: bool | None = None, max_workers: int = 10) -> dict[str, Any]:
        """Run fn(i) concurrently on the operator's own account; count successes."""
        _require_authorized(authorized, self.authorized)
        if n < 1:
            raise ValueError("n must be >= 1")

        def one(i: int) -> dict[str, Any]:
            try:
                result = fn(i)
            except Exception as exc:  # counted, not hidden
                return {"index": i, "success": False, "error": f"{type(exc).__name__}: {exc}"}
            status = getattr(result, "status", None)
            if isinstance(result, dict) and "success" in result:
                success = bool(result["success"])
            elif isinstance(status, int):
                success = 200 <= status < 300
            else:
                success = bool(result)
            return {"index": i, "success": success, "status": status}

        with ThreadPoolExecutor(max_workers=min(max_workers, n)) as pool:
            results = list(pool.map(one, range(n)))
        successes = sum(1 for r in results if r["success"])
        return {"n": n, "successes": successes, "failures": n - successes,
                "errors": [r["error"] for r in results if "error" in r],
                "results": results,
                "note": "more than one success on a once-only action indicates a race"}

    @staticmethod
    def business_logic_checks(values: dict[str, Any] | list[str] | None = None) -> list[dict[str, Any]]:
        """Planner only: negative/zero/huge cases per numeric field. No requests."""
        fields = list(values.keys()) if isinstance(values, dict) else list(values or ["amount"])
        variants = [("negative", -1), ("zero", 0), ("huge", 10 ** 12),
                    ("fractional_cent", 0.001), ("negative_huge", -(10 ** 12)),
                    ("string_number", "1"), ("null", None)]
        cases = []
        for field_name in fields:
            for label, value in variants:
                cases.append({"field": field_name, "case": label, "value": value,
                              "expect": "rejected with 4xx and no state change",
                              "note": "run on operator's own account only"})
        return cases


# --------------------------------------------------------------------------
# Env leakage classification
# --------------------------------------------------------------------------

_PUBLIC_PREFIXES = ("VITE_", "REACT_APP_", "NEXT_PUBLIC_")
_SECRET_NAME_WORDS = ("SECRET", "PRIVATE", "PASSWORD", "PASSWD", "SERVICE_ROLE",
                      "SIGNING", "MNEMONIC", "SEED", "DATABASE_URL", "CLIENT_SECRET")
_ASSIGN_ENV_RE = re.compile(
    r"""(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*["'](?P<value>[^"'\s]{4,})["']""")


class EnvLeakageClassifier:
    """Classify frontend env vars; public prefixes do not make secrets safe."""

    @staticmethod
    def classify_env_vars(js_text: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for lineno, line in enumerate((js_text or "").splitlines(), start=1):
            for m in _ASSIGN_ENV_RE.finditer(line):
                name, value = m.group("name"), m.group("value")
                prefix = next((p for p in _PUBLIC_PREFIXES if name.startswith(p)), None)
                upper = name.upper()
                secret_word = next((w for w in _SECRET_NAME_WORDS if w in upper), None)
                if prefix and secret_word:
                    classification = "secret"
                    reason = (f"{prefix} vars ship to the browser but the name "
                              f"contains {secret_word}")
                elif prefix:
                    classification, reason = "public", f"{prefix} vars are browser exposed by design"
                elif secret_word:
                    classification, reason = "secret", f"name contains {secret_word}"
                else:
                    continue
                key = (name, classification)
                if key in seen:
                    continue
                seen.add(key)
                results.append({"name": name, "classification": classification,
                                "prefix": prefix, "reason": reason, "line": lineno,
                                "redacted": redact(value)})
        for hit in classify_bundle(js_text or ""):
            key = (hit.context, hit.classification)
            if key in seen:
                continue
            seen.add(key)
            results.append({"name": hit.context, "kind": hit.kind,
                            "classification": hit.classification,
                            "prefix": next((p for p in _PUBLIC_PREFIXES
                                            if hit.context.startswith(p)), None),
                            "reason": f"bundle classifier: {hit.kind}",
                            "line": hit.line, "redacted": hit.redacted,
                            "confidence": hit.confidence})
        return sorted(results, key=lambda r: (r["line"], r["name"]))

    classify = classify_env_vars
