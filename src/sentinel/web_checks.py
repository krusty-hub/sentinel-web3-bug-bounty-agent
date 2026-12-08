"""Benign SQLi, exposed-route, and unauthenticated-admin checks.

Safety contract:
- Active checks require explicit authorization and an in-scope URL.
- SQLi uses only a quote and harmless true/false differentials. It never
  extracts data, never sends UNION or destructive payloads, and never
  uses a delay payload.
- Sensitive-route checks send one unauthenticated GET per route. They do
  not guess credentials or send authentication-bypass payloads.
- A host is stopped after 429, a WAF-style block, or a transport error.
- Evidence is redacted and truncated. Discovered credentials are never
  used or validated.
"""

from __future__ import annotations

import difflib
import hashlib
import re
import time
import uuid
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from .scope import ScopeViolation
from .web2 import redact_text

SQL_ERROR_MARKERS = (
    "sql syntax", "syntax error", "mysql", "postgresql", "sqlite",
    "ora-", "unclosed quotation", "odbc", "psql", "sqlstate",
    "pg_query", "mysqli", "sql server", "syntaxerror",
)

STANDARD_SENSITIVE_PATHS = (
    "/admin", "/debug", "/internal", "/_debug", "/api/admin",
    "/api/debug", "/api/internal", "/swagger", "/openapi.json",
    "/graphql", "/actuator/env", "/.env", "/.git/HEAD",
)

_SENSITIVE_ROUTE_RE = re.compile(
    r"(?:^|/)(?:admin|administrator|internal|debug|_debug|actuator|"
    r"swagger|openapi|graphql|metrics|pprof|console|manage|management|"
    r"private|config|settings)(?:/|$|\.)|(?:^|/)\.env(?:$|\.)|"
    r"(?:^|/)\.git(?:/|$)",
    re.IGNORECASE,
)
_LOGIN_RE = re.compile(
    r"type\s*=\s*[\"']password[\"']|sign[ -]?in|log[ -]?in|"
    r"connect wallet|unauthorized|authentication required",
    re.IGNORECASE,
)
_WAF_RE = re.compile(
    r"attention required|just a moment|checking your browser|"
    r"rate limit|too many requests|request blocked|"
    r"cf-challenge|challenge-platform",
    re.IGNORECASE,
)


def _require_authorized(authorized: bool | None, default: bool) -> None:
    if (default if authorized is None else authorized) is not True:
        raise PermissionError("active web checks require authorized=True explicitly")


def _require_scope(scope: Any, url: str) -> None:
    checker = getattr(scope, "is_url_in_scope", None) or getattr(
        scope, "is_domain_in_scope", None)
    if checker is None or not checker(url):
        raise ScopeViolation(f"url out of scope: {url!r}")


def _body(response: Any) -> str:
    text = getattr(response, "text", "")
    if callable(text):
        text = text()
    if isinstance(text, str):
        return text
    raw = getattr(response, "body", b"") or b""
    return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)


def _headers(response: Any) -> dict[str, str]:
    raw = getattr(response, "headers", {}) or {}
    try:
        items = raw.items()
    except AttributeError:
        items = raw
    return {str(k).lower(): str(v) for k, v in items}


def _with_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    query = [(k, v) for k, v in parse_qsl(parsed.query) if k != param]
    query.append((param, value))
    return urlunparse(parsed._replace(query=urlencode(query), fragment=""))


def _normalize(body: str, values: tuple[str, ...] = ()) -> str:
    text = body or ""
    for value in values:
        if value:
            text = text.replace(value, "<probe>")
    text = re.sub(r"\b\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\b", "<time>", text)
    text = re.sub(r"\s+", " ", text).strip().lower()
    return text[:20000]


def _similarity(left: str, right: str) -> float:
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return difflib.SequenceMatcher(None, left, right).ratio()


class _StoppedHosts:
    def __init__(self) -> None:
        self.hosts: set[str] = set()

    def stopped(self, url: str) -> bool:
        return (urlparse(url).hostname or "") in self.hosts

    def note(self, url: str, status: int, body: str) -> None:
        if status == 429 or (status in (403, 503) and _WAF_RE.search(body)):
            self.hosts.add(urlparse(url).hostname or "")

    def stop(self, url: str) -> None:
        self.hosts.add(urlparse(url).hostname or "")


class SqliDifferentialTester:
    """Quote plus true/false SQL injection differential, no extraction."""

    def __init__(self, client: Any, scope: Any, authorized: bool = False) -> None:
        self.client, self.scope, self.authorized = client, scope, authorized
        self.request_count = 0
        self._stopped = _StoppedHosts()

    def test(self, url: str, param: str,
             authorized: bool | None = None) -> dict[str, Any]:
        _require_authorized(authorized, self.authorized)
        _require_scope(self.scope, url)
        if self._stopped.stopped(url):
            return self._result(url, param, "inconclusive",
                                {"skipped": "host stopped after 429, WAF, or transport error"})
        original = dict(parse_qsl(urlparse(url).query)).get(param, "")
        baseline_value = original or "sentinelbaseline"
        probes = {
            "baseline": baseline_value,
            "quote": baseline_value + "'",
            "boolean_true": baseline_value + "' AND '1'='1",
            "boolean_false": baseline_value + "' AND '1'='2",
        }
        evidence: dict[str, Any] = {
            "param": param,
            "method": "quote and harmless true/false differential only",
            "probes": {},
        }
        bodies: dict[str, str] = {}
        statuses: dict[str, int] = {}
        for name, value in probes.items():
            probe_url = _with_param(url, param, value)
            _require_scope(self.scope, probe_url)
            if self._stopped.stopped(probe_url):
                evidence["probes"][name] = {"url": probe_url, "skipped": "host stopped"}
                continue
            self.request_count += 1
            start = time.monotonic()
            try:
                response = self.client.request("GET", probe_url, {})
            except Exception as exc:
                self._stopped.stop(probe_url)
                evidence["probes"][name] = {
                    "url": probe_url,
                    "error": f"{type(exc).__name__}: {exc}",
                    "note": "host stopped after transport error",
                }
                continue
            elapsed = time.monotonic() - start
            body = _body(response)
            status = int(getattr(response, "status", 0) or 0)
            bodies[name] = body
            statuses[name] = status
            self._stopped.note(probe_url, status, body)
            evidence["probes"][name] = {
                "url": probe_url,
                "status": status,
                "elapsed_seconds": round(elapsed, 3),
                "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
                "body_excerpt": redact_text(body, 300),
                "sql_error": any(marker in body.lower()
                                 for marker in SQL_ERROR_MARKERS),
            }
        if len(bodies) < 4:
            evidence["note"] = "incomplete differential, coverage limit"
            return self._result(url, param, "inconclusive", evidence)
        values = tuple(probes.values())
        normalized = {name: _normalize(body, values)
                      for name, body in bodies.items()}
        sim_true_baseline = _similarity(normalized["boolean_true"],
                                        normalized["baseline"])
        sim_false_baseline = _similarity(normalized["boolean_false"],
                                         normalized["baseline"])
        sim_true_false = _similarity(normalized["boolean_true"],
                                     normalized["boolean_false"])
        baseline_error = evidence["probes"]["baseline"]["sql_error"]
        probe_error = any(evidence["probes"][name]["sql_error"]
                          for name in ("quote", "boolean_true", "boolean_false"))
        baseline_ok = statuses["baseline"] < 400
        error_differential = bool(
            baseline_ok and probe_error and not baseline_error)
        boolean_differential = bool(
            baseline_ok
            and statuses["boolean_true"] == statuses["boolean_false"]
            and sim_true_baseline >= 0.92
            and sim_false_baseline <= 0.80
            and sim_true_false <= 0.80)
        evidence.update({
            "error_differential": error_differential,
            "boolean_differential": boolean_differential,
            "similarity_true_to_baseline": round(sim_true_baseline, 4),
            "similarity_false_to_baseline": round(sim_false_baseline, 4),
            "similarity_true_to_false": round(sim_true_false, 4),
            "time_differential": False,
            "time_note": "elapsed times recorded only, no delay payload sent",
        })
        if error_differential or boolean_differential:
            finding = {
                "title": f"SQL injection differential in {param} parameter",
                "severity": "high",
                "cwe": "CWE-89",
                "component": url,
                "root_cause": "A quote or harmless true/false condition in "
                              f"the {param} parameter changed database "
                              "error or result behaviour versus baseline.",
                "description": "SENTINEL sent only baseline, quote, true, "
                               "and false probes. No data was extracted.",
                "impact": "An attacker may be able to manipulate the "
                          "underlying SQL query.",
                "remediation": "Use parameterized queries or prepared "
                               "statements for every user-controlled value.",
                "confidence": 0.88 if error_differential else 0.82,
                "detector": "sqli_differential",
                "vuln_class": "sql_injection",
                "poc_steps": [
                    "Send the baseline request in the captured evidence.",
                    "Send the quote, true, and false variants of the same parameter.",
                    "Compare status, SQL error markers, and body similarity.",
                    "Stop at the differential. Do not extract data.",
                ],
            }
            return self._result(url, param, "confirmed", evidence, finding)
        if not baseline_ok:
            evidence["note"] = "baseline was not a successful response"
            return self._result(url, param, "inconclusive", evidence)
        if sim_true_false <= 0.80 and statuses["boolean_true"] == statuses["boolean_false"]:
            evidence["note"] = "true/false bodies differed without a baseline match"
            return self._result(url, param, "inconclusive", evidence)
        return self._result(url, param, "not_vulnerable", evidence)

    @staticmethod
    def _result(url: str, param: str, verdict: str,
                evidence: dict[str, Any],
                finding: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"test": "sqli_differential", "endpoint": url,
                "verdict": verdict, "evidence": evidence, "finding": finding}


def is_sensitive_route(value: str) -> bool:
    path = urlparse(value).path if "://" in value else value.split("?")[0]
    if re.search(r"/(?:admin|administrator)/(?:login|signin)(?:/|$)",
                 path, re.IGNORECASE):
        return False
    return bool(_SENSITIVE_ROUTE_RE.search(path))


def _sensitive_marker(path: str, body: str, content_type: str) -> str | None:
    lower = body.lower()
    if path.endswith("/.env") or path == "/.env":
        match = re.search(
            r"(?im)^[A-Z0-9_]*?(?:SECRET|PASSWORD|TOKEN|API_KEY|"
            r"DATABASE_URL|PRIVATE)[A-Z0-9_]*\s*=", body)
        return "environment assignment" if match else None
    if path.endswith("/.git/HEAD"):
        return "git ref" if lower.lstrip().startswith("ref:") else None
    if "actuator/env" in path:
        return "actuator env" if "propertysources" in lower else None
    if "openapi" in path or "swagger" in path:
        if '"openapi"' in lower or '"swagger"' in lower or "swagger ui" in lower:
            return "api schema"
        return None
    if path.rstrip("/").endswith("/graphql"):
        return "graphql schema" if "__schema" in lower else None
    if _LOGIN_RE.search(body):
        return None
    if re.search(r'"(?:admin|users|config|settings|internal|debug)"\s*:',
                 lower):
        return "sensitive json keys"
    if re.search(r"<title>[^<]*(?:admin|dashboard|internal|debug|console)",
                 lower):
        return "sensitive page title"
    if "text/html" in content_type.lower() and re.search(
            r"\b(?:admin dashboard|internal dashboard|debug console|"
            r"management console)\b", lower):
        return "sensitive dashboard text"
    return None


class SensitiveRouteChecker:
    """Unauthenticated status check for discovered sensitive routes."""

    def __init__(self, client: Any, scope: Any, authorized: bool = False) -> None:
        self.client, self.scope, self.authorized = client, scope, authorized
        self.request_count = 0
        self._stopped = _StoppedHosts()
        self._baselines: dict[str, dict[str, Any]] = {}

    def _get(self, url: str) -> tuple[int, str, dict[str, str], str | None]:
        _require_scope(self.scope, url)
        self.request_count += 1
        try:
            response = self.client.request("GET", url, {})
        except Exception as exc:
            self._stopped.stop(url)
            return 0, "", {}, f"{type(exc).__name__}: {exc}"
        body = _body(response)
        status = int(getattr(response, "status", 0) or 0)
        self._stopped.note(url, status, body)
        return status, body, _headers(response), None

    def _baseline(self, origin: str) -> dict[str, Any]:
        if origin in self._baselines:
            return self._baselines[origin]
        url = urljoin(origin.rstrip("/") + "/",
                      "sentinel-not-found-" + uuid.uuid4().hex[:16])
        if self._stopped.stopped(url):
            baseline = {"url": url, "status": 0, "body": "",
                        "error": "host stopped"}
        else:
            status, body, headers, error = self._get(url)
            baseline = {"url": url, "status": status, "body": body,
                        "content_type": headers.get("content-type", ""),
                        "error": error}
        self._baselines[origin] = baseline
        return baseline

    def test(self, url: str, authorized: bool | None = None,
             source: str = "discovered") -> dict[str, Any]:
        _require_authorized(authorized, self.authorized)
        _require_scope(self.scope, url)
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if self._stopped.stopped(url):
            return self._result(url, "inconclusive",
                                {"source": source,
                                 "skipped": "host stopped after 429, WAF, or transport error"})
        baseline = self._baseline(origin)
        if self._stopped.stopped(url):
            return self._result(url, "inconclusive",
                                {"source": source, "baseline": self._baseline_evidence(baseline),
                                 "skipped": "host stopped during baseline"})
        status, body, headers, error = self._get(url)
        content_type = headers.get("content-type", "")
        marker = _sensitive_marker(parsed.path, body, content_type)
        similarity = _similarity(_normalize(body),
                                 _normalize(baseline.get("body") or ""))
        spa_fallback = bool(status == baseline.get("status")
                            and similarity >= 0.92)
        evidence = {
            "source": source,
            "status": status,
            "content_type": content_type,
            "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
            "body_excerpt": redact_text(body, 300),
            "sensitive_marker": marker,
            "spa_fallback_similarity": round(similarity, 4),
            "spa_fallback": spa_fallback,
            "baseline": self._baseline_evidence(baseline),
            "error": error,
            "note": "one unauthenticated GET only, no credentials or bypass payload",
        }
        if error:
            return self._result(url, "inconclusive", evidence)
        if status == 200 and marker and not spa_fallback:
            finding = {
                "title": f"Unauthenticated sensitive route exposed: {parsed.path}",
                "severity": "high" if marker in (
                    "environment assignment", "git ref", "actuator env")
                    else "medium",
                "cwe": "CWE-862",
                "component": url,
                "root_cause": "A sensitive route returned 200 without "
                              "authentication and differed from the "
                              "not-found baseline.",
                "description": "SENTINEL sent one unauthenticated GET and "
                               "stopped. No credentials were guessed and "
                               "no other-user data was accessed.",
                "impact": "Unauthenticated users may reach sensitive "
                          "configuration, schema, or administration surface.",
                "remediation": "Require authentication and server-side "
                               "authorization, or remove the route from "
                               "production.",
                "confidence": 0.9,
                "detector": "sensitive_route_unauthenticated",
                "vuln_class": "admin_exposure",
                "poc_steps": [
                    "Send one unauthenticated GET to the captured URL.",
                    "Compare it with the captured not-found baseline.",
                    "Stop at the 200 response and sensitive marker.",
                ],
            }
            return self._result(url, "confirmed", evidence, finding)
        if status in (401, 403, 404, 405) or spa_fallback:
            return self._result(url, "not_vulnerable", evidence)
        if status == 200:
            evidence["note"] += "; 200 without a sensitive marker is not proof"
            return self._result(url, "inconclusive", evidence)
        return self._result(url, "inconclusive", evidence)

    @staticmethod
    def _baseline_evidence(baseline: dict[str, Any]) -> dict[str, Any]:
        return {
            "url": baseline.get("url"),
            "status": baseline.get("status"),
            "content_type": baseline.get("content_type", ""),
            "body_sha256": hashlib.sha256(
                (baseline.get("body") or "").encode()).hexdigest(),
            "error": baseline.get("error"),
        }

    @staticmethod
    def _result(url: str, verdict: str, evidence: dict[str, Any],
                finding: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"test": "sensitive_route_unauthenticated", "endpoint": url,
                "verdict": verdict, "evidence": evidence, "finding": finding}


def sqli_candidates(surface: dict[str, Any], cap: int = 16) -> list[dict[str, str]]:
    """Discovered parameter candidates, database-like params first."""
    candidates: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(url: str, param: str, source: str) -> None:
        key = (url.split("#")[0], param)
        if url.startswith(("http://", "https://")) and param and key not in seen:
            seen.add(key)
            candidates.append({"url": key[0], "param": param, "source": source})

    for candidate in surface.get("xss_candidates") or []:
        add(candidate.get("url", ""), candidate.get("param", ""),
            candidate.get("source", "discovered"))
    page_urls = [page.get("url", "") for page in surface.get("web_pages") or []
                 if page.get("status") and int(page["status"]) < 400]
    origins = []
    for url in page_urls:
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in origins:
            origins.append(origin)
    for route in surface.get("routes") or []:
        if "?" not in route:
            continue
        path, query = route.split("?", 1)
        for origin in origins:
            for param, _ in parse_qsl(query):
                add(urljoin(origin + "/", path.lstrip("/")), param,
                    "bundle_route_param")
    skip_params = {"format", "width", "height", "quality", "dpr",
                   "sign", "sv", "utm_source", "utm_medium",
                   "utm_campaign", "utm_content"}
    for pair in surface.get("param_routes") or []:
        route = pair.get("route", "")
        param = pair.get("param", "")
        if param.lower() in skip_params or re.search(
                r"(?:^|/)(?:media|card_img|image|images|static|assets)(?:/|$)"
                r"|\.(?:png|jpe?g|gif|svg|webp|css|js|woff2?)$",
                route, re.IGNORECASE):
            continue
        if route.startswith(("http://", "https://")):
            add(route, param, "bundle_param_route")
        elif route.startswith("/"):
            pair_origins = [pair["origin"]] if pair.get("origin") else origins
            for origin in pair_origins:
                add(urljoin(origin + "/", route.lstrip("/")), param,
                    "bundle_param_route")
    priority = ("id", "search", "query", "q", "keyword", "term", "name",
                "address", "hash", "tx", "block", "height", "user", "account")
    candidates.sort(key=lambda c: (
        priority.index(c["param"].lower())
        if c["param"].lower() in priority else len(priority),
        0 if "/api/" in c["url"] or "search" in c["url"] else 1,
        c["url"], c["param"]))
    return candidates[:cap]


def sensitive_route_candidates(surface: dict[str, Any],
                               include_standard: bool = True,
                               cap: int = 80) -> list[dict[str, str]]:
    """Discovered sensitive routes plus standard paths per fetched origin."""
    candidates: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(url: str, source: str) -> None:
        clean = url.split("#")[0]
        if clean.startswith(("http://", "https://")) and clean not in seen:
            seen.add(clean)
            candidates.append({"url": clean, "source": source})

    origins: list[str] = []
    for page in surface.get("web_pages") or []:
        url = page.get("url", "")
        if not url:
            continue
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if origin not in origins:
            origins.append(origin)
        for link in page.get("links") or []:
            if is_sensitive_route(link):
                add(link, "page_link")
    for route in surface.get("routes") or []:
        if not is_sensitive_route(route):
            continue
        if route.startswith(("http://", "https://")):
            add(route, "bundle_route")
        else:
            for origin in origins:
                add(urljoin(origin + "/", route.lstrip("/")), "bundle_route")
    if include_standard:
        for origin in origins:
            for path in STANDARD_SENSITIVE_PATHS:
                add(urljoin(origin + "/", path.lstrip("/")), "standard_path")
    return candidates[:cap]
