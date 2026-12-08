"""Surface mapping: JS bundles, OpenAPI, GraphQL, auth flows, Solidity.

Everything here is local parsing except GraphQLClient.introspect and
EndpointFuzzer.run, which talk to a target and therefore go through the
scope-enforcing HttpClient. The fuzzer and the external tool adapters
refuse to run without an explicit authorized flag.
"""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlparse

from . import secrets as _secrets
from .abi import parse_abi
from .http_client import HttpClient
from .scope import ScopeViolation

# -- JS surface ----------------------------------------------------------

_QUOTED_RE = re.compile(r"""["'`]([^"'`\s]{1,300})["'`]""")
_URL_RE = re.compile(r"https?://[^\s\"'`<>\)]+|wss?://[^\s\"'`<>\)]+")
_FETCH_RE = re.compile(
    r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|"""
    r"""\.(?:get|post|put|patch|delete))\s*\(\s*["'`]([^"'`]+)["'`]"""
)
_ENV_RE = re.compile(
    r"(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]*)"
    r"|\b((?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]+)\b"
)
_ROLE_CALL_RE = re.compile(
    r"""(?:hasRole|requireRole|checkRole|isRole|role\s*[:=]+)\s*\(?\s*"""
    r"""["']([A-Za-z0-9_\- ]{2,40})["']"""
)
_KNOWN_ROLES = {
    "admin", "administrator", "owner", "superadmin", "super_admin",
    "moderator", "operator", "minter", "pauser", "upgrader", "governor",
    "guardian", "keeper", "relayer", "validator", "user", "member",
    "viewer", "editor", "manager", "support", "auditor",
}
_THIRD_PARTY_PATTERNS: dict[str, tuple[str, ...]] = {
    "supabase": (".supabase.co", ".supabase.in"),
    "firebase": (
        ".firebaseio.com", ".firebaseapp.com", "firestore.googleapis.com",
        "identitytoolkit.googleapis.com",
    ),
    "sentry": (".sentry.io", "sentry.io"),
    "analytics": (
        "google-analytics.com", "googletagmanager.com", "segment.io",
        "segment.com", "mixpanel.com", "amplitude.com", "posthog.com",
        "plausible.io", "hotjar.com", "fullstory.com",
    ),
    "cloud_storage": (
        ".s3.amazonaws.com", "s3.amazonaws.com",
        "storage.googleapis.com", ".cloudfront.net",
        ".blob.core.windows.net", ".ipfs.io", "ipfs.io",
        ".arweave.net", "arweave.net",
    ),
}


def _classify_env_var(name: str, secret_contexts: dict[str, str]) -> dict[str, Any]:
    if name in secret_contexts:
        return {
            "name": name,
            "classification": secret_contexts[name],
            "source": "secrets_module",
        }
    low = name.lower()
    public_hints = getattr(_secrets, "_PUBLIC_NAME_HINTS", ())
    secret_hints = getattr(_secrets, "_SECRET_NAME_HINTS", ())
    if low.startswith(("next_public_", "vite_", "react_app_", "public_")):
        classification = "public"
    elif any(hint in low for hint in secret_hints):
        classification = "secret"
    elif any(hint in low for hint in public_hints):
        classification = "public"
    else:
        classification = "unknown"
    return {"name": name, "classification": classification,
            "source": "name_heuristic"}


_PARAM_DENY = {
    "null", "undefined", "true", "false", "invariant", "data", "url",
    "display", "family", "dpl", "ray", "te", "pe", "ci", "ce",
}
_PARAM_DENY_PREFIXES = ("utm_", "__cf_", "amp;")


def _plausible_param(name: str) -> bool:
    low = name.lower()
    return bool(
        2 <= len(name) <= 40
        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", name)
        and low not in _PARAM_DENY
        and not low.startswith(_PARAM_DENY_PREFIXES))


def extract_js_surface(js_text: str) -> dict[str, Any]:
    js_text = html.unescape(js_text or "")
    """Extract routes, API paths, params, roles, and third parties."""
    routes: set[str] = set()
    api_paths: set[str] = set()
    params: set[str] = set()
    param_routes: set[tuple[str, str]] = set()
    websockets: set[str] = set()
    third_party: dict[str, set[str]] = {
        key: set() for key in _THIRD_PARTY_PATTERNS
    }

    def note_url(value: str) -> None:
        if "?" in value:
            route = value.split("?", 1)[0]
            if "://" in route:
                route = urlparse(route).path
            for key, _ in parse_qsl(value.split("?", 1)[1]):
                params.add(key)
                if route.startswith("/"):
                    param_routes.add((route, key))
        host = urlparse(value).hostname or ""
        for category, suffixes in _THIRD_PARTY_PATTERNS.items():
            if any(host == s.lstrip(".") or host.endswith(s)
                   for s in suffixes):
                third_party[category].add(host)

    for match in _URL_RE.finditer(js_text):
        url = match.group(0).rstrip(".,;")
        note_url(url)
        if url.startswith(("ws://", "wss://")):
            websockets.add(url)
        path = urlparse(url).path
        if "/api/" in path or path.endswith("/api"):
            api_paths.add(path)

    for match in _FETCH_RE.finditer(js_text):
        value = match.group(1)
        note_url(value)
        path = urlparse(value).path if "://" in value else value.split("?")[0]
        if path.startswith("/"):
            api_paths.add(path)
            routes.add(path)

    for match in _QUOTED_RE.finditer(js_text):
        value = match.group(1)
        if value.startswith("/") and not value.startswith("//"):
            path = value.split("?")[0].split("#")[0]
            if re.fullmatch(r"/[A-Za-z0-9_\-./:\[\]*]*", path) and len(path) > 1:
                routes.add(path)
                if "/api/" in path or path.endswith("/api"):
                    api_paths.add(path)
            if "?" in value:
                for key, _ in parse_qsl(value.split("?", 1)[1]):
                    params.add(key)
                    if path.startswith("/"):
                        param_routes.add((path, key))
        if value.startswith(("ws://", "wss://")):
            websockets.add(value)

    for match in re.finditer(
        r"""searchParams\.get\(\s*["']([\w\-]+)["']\s*\)""", js_text
    ):
        params.add(match.group(1))
    for match in re.finditer(
            r"""["'`][^"'`\s]*[?&]([A-Za-z_][\w\-]{1,40})=""", js_text):
        params.add(match.group(1))

    for match in re.finditer(
            r"[`\"']((?:/api/|api/|/v[0-9]+/|v[0-9]+/)[^`\"'\s]{0,240})[`\"']",
            js_text):
        value = match.group(1)
        path = value.split("?")[0]
        path = re.sub(r"\$\{[^}]+\}", "{id}", path)
        if not path.startswith("/"):
            path = "/" + path
        if re.fullmatch(r"/[A-Za-z0-9_\-./:{}\[\]*]*", path):
            routes.add(path)
            api_paths.add(path)
        if "?" in value:
            for key, _ in parse_qsl(value.split("?", 1)[1]):
                params.add(key)
                param_routes.add((path, key))
    for match in re.finditer(r"[`\"']([^`\"']*/api/[^`\"'\s]{0,240})[`\"']",
                             js_text):
        value = match.group(1)
        path = "/api/" + value.split("/api/", 1)[1].split("?")[0]
        path = re.sub(r"\$\{[^}]+\}", "{id}", path)
        if re.fullmatch(r"/[A-Za-z0-9_\-./:{}\[\]*]*", path):
            routes.add(path)
            api_paths.add(path)
    roles: set[str] = set()
    for match in _ROLE_CALL_RE.finditer(js_text):
        roles.add(match.group(1).strip().lower())
    for match in _QUOTED_RE.finditer(js_text):
        value = match.group(1).strip().lower()
        if value in _KNOWN_ROLES:
            roles.add(value)
    for match in re.finditer(r"\b(only[A-Z]\w+|DEFAULT_ADMIN_ROLE|\w+_ROLE)\b",
                             js_text):
        roles.add(match.group(1))

    if re.search(r"new\s+WebSocket|socket\.io|\bio\s*\(", js_text):
        for match in re.finditer(
            r"""(?:new\s+WebSocket|io)\s*\(\s*["'`]([^"'`]+)["'`]""", js_text
        ):
            websockets.add(match.group(1))

    hits = _secrets.classify_bundle(js_text)
    secret_contexts = {hit.context: hit.classification for hit in hits}
    env_names: set[str] = set()
    for match in _ENV_RE.finditer(js_text):
        name = match.group(1) or match.group(2)
        if name:
            env_names.add(name)
    env_vars = [
        _classify_env_var(name, secret_contexts)
        for name in sorted(env_names)
    ]

    return {
        "routes": sorted(routes),
        "api_paths": sorted(api_paths),
        "params": sorted(p for p in params if _plausible_param(p)),
        "param_routes": [
            {"route": route, "param": param}
            for route, param in sorted(param_routes)
            if _plausible_param(param)],
        "roles": sorted(roles),
        "websockets": sorted(websockets),
        "third_party": {
            key: sorted(values)
            for key, values in third_party.items() if values
        },
        "env_vars": env_vars,
        "secret_hits": [hit.to_dict() for hit in hits],
    }


# -- OpenAPI -------------------------------------------------------------

_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head",
                 "options", "trace")


def _resolve_ref(spec: dict[str, Any], node: Any) -> Any:
    if isinstance(node, dict) and isinstance(node.get("$ref"), str):
        ref = node["$ref"]
        if ref.startswith("#/"):
            current: Any = spec
            for part in ref[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                if not isinstance(current, dict) or part not in current:
                    return node
                current = current[part]
            return current
    return node


def parse_openapi(spec: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten an OpenAPI 3 or Swagger 2 spec into an endpoint list."""
    if not isinstance(spec, dict):
        raise ValueError("OpenAPI spec must be a dict")
    global_security = spec.get("security") or []
    endpoints: list[dict[str, Any]] = []
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return endpoints
    for path, item in paths.items():
        item = _resolve_ref(spec, item)
        if not isinstance(item, dict):
            continue
        shared_params = item.get("parameters") or []
        for method in _HTTP_METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            params: list[dict[str, Any]] = []
            for raw in list(shared_params) + list(
                operation.get("parameters") or []
            ):
                param = _resolve_ref(spec, raw)
                if isinstance(param, dict) and param.get("name"):
                    params.append({
                        "name": param["name"],
                        "in": param.get("in", "query"),
                        "required": bool(param.get("required")),
                        "type": (param.get("schema") or {}).get("type")
                        or param.get("type"),
                    })
            security = operation.get("security", global_security)
            roles: list[str] = []
            for requirement in security or []:
                if isinstance(requirement, dict):
                    for scopes in requirement.values():
                        if isinstance(scopes, list):
                            roles.extend(str(s) for s in scopes)
            for key in ("x-roles", "x-required-roles"):
                value = operation.get(key)
                if isinstance(value, list):
                    roles.extend(str(v) for v in value)
            endpoints.append({
                "method": method.upper(),
                "path": path,
                "params": params,
                "auth_required": bool(security),
                "roles": sorted(set(roles)),
                "operation_id": operation.get("operationId"),
                "summary": operation.get("summary"),
            })
    return sorted(endpoints, key=lambda e: (e["path"], e["method"]))


# -- GraphQL -------------------------------------------------------------

INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        args { name type { kind name ofType { kind name } } }
        type { kind name ofType { kind name } }
      }
      inputFields { name }
      enumValues { name }
    }
  }
}
""".strip()


def parse_graphql_schema(data: Any) -> dict[str, Any]:
    """Parse an introspection response into types, queries, mutations."""
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        schema = data["data"].get("__schema") or {}
    elif isinstance(data, dict):
        schema = data.get("__schema") or data
    else:
        schema = {}
    if not isinstance(schema, dict):
        schema = {}
    types: list[dict[str, Any]] = []
    by_name: dict[str, dict[str, Any]] = {}
    for entry in schema.get("types") or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", ""))
        if not name or name.startswith("__"):
            continue
        fields = [
            str(f.get("name"))
            for f in entry.get("fields") or []
            if isinstance(f, dict) and f.get("name")
        ]
        parsed = {
            "name": name,
            "kind": entry.get("kind"),
            "fields": fields,
            "input_fields": [
                str(f.get("name"))
                for f in entry.get("inputFields") or []
                if isinstance(f, dict) and f.get("name")
            ],
            "enum_values": [
                str(v.get("name"))
                for v in entry.get("enumValues") or []
                if isinstance(v, dict) and v.get("name")
            ],
        }
        types.append(parsed)
        by_name[name] = parsed

    def root_fields(key: str) -> list[str]:
        root = schema.get(key) or {}
        name = root.get("name") if isinstance(root, dict) else None
        return list(by_name.get(name, {}).get("fields", [])) if name else []

    return {
        "types": sorted(types, key=lambda t: t["name"]),
        "queries": root_fields("queryType"),
        "mutations": root_fields("mutationType"),
        "subscriptions": root_fields("subscriptionType"),
    }


class GraphQLClient:
    """GraphQL introspection against a target endpoint, scope checked."""

    def __init__(
        self,
        http: HttpClient,
        url: str,
        scope: Any | None = None,
    ) -> None:
        self.http = http
        self.url = url
        self.scope = scope

    def _check_scope(self) -> None:
        if self.scope is None:
            return
        checker = getattr(self.scope, "is_url_in_scope", None) or getattr(
            self.scope, "is_domain_in_scope", None
        )
        if checker is not None and not checker(self.url):
            raise ScopeViolation(f"graphql url out of scope: {self.url!r}")

    def introspect(
        self, headers: dict[str, str] | None = None
    ) -> dict[str, Any]:
        self._check_scope()
        response = self.http.post(
            self.url,
            headers=headers,
            json_body={"query": INTROSPECTION_QUERY},
        )
        if response.status >= 400:
            return {"error": f"http_{response.status}",
                    "status": response.status,
                    "body": response.text[:500]}
        try:
            data = response.json()
        except ValueError:
            return {"error": "invalid_json", "body": response.text[:500]}
        if isinstance(data, dict) and data.get("errors") and not (
            data.get("data") or {}
        ).get("__schema"):
            return {"error": "graphql_errors", "errors": data["errors"]}
        return parse_graphql_schema(data)


# -- Auth flows ----------------------------------------------------------

_AUTH_PATTERNS: dict[str, tuple[str, str]] = {
    "login": ("Login", r"\b(log\s?in|sign\s?in|authenticate)\b"),
    "register": ("Register", r"\b(register|sign\s?up|create\s+account)\b"),
    "password_reset": (
        "Password reset",
        r"\b(password\s+reset|reset\s+password|forgot\s+password)\b",
    ),
    "oauth": ("OAuth", r"\b(oauth|oidc|openid|sso|google\s+login)\b"),
    "siwe": (
        "Sign in with Ethereum",
        r"\b(siwe|sign[-\s]in\s+with\s+ethereum|personal_sign)\b",
    ),
    "mfa": ("MFA", r"\b(mfa|2fa|totp|two[-\s]factor|otp)\b"),
    "logout": ("Logout", r"\b(log\s?out|sign\s?out)\b"),
    "email_verify": (
        "Email verification",
        r"\b(verify\s+(your\s+)?email|email\s+verification|confirm\s+email)\b",
    ),
    "session_refresh": (
        "Session refresh", r"\b(refresh\s+token|session\s+refresh)\b"
    ),
}
_AUTH_EDGES = [
    ("register", "email_verify"),
    ("register", "login"),
    ("email_verify", "login"),
    ("login", "mfa"),
    ("login", "session_refresh"),
    ("login", "logout"),
    ("password_reset", "login"),
    ("oauth", "login"),
    ("siwe", "login"),
    ("siwe", "session_refresh"),
]


def extract_auth_flows(
    texts: str | list[str] | dict[str, str],
) -> dict[str, Any]:
    """Build an auth state machine from keyword evidence in texts.

    Nodes are flows with at least one keyword hit. Edges are the
    canonical transitions between present nodes. Evidence is counts
    only, raw text is never copied into the result.
    """
    if isinstance(texts, str):
        corpus = [texts]
    elif isinstance(texts, dict):
        corpus = [str(v) for v in texts.values()]
    else:
        corpus = [str(t) for t in texts]
    joined = "\n".join(corpus)
    nodes: list[dict[str, Any]] = []
    present: set[str] = set()
    for node_id, (label, pattern) in _AUTH_PATTERNS.items():
        count = len(re.findall(pattern, joined, re.IGNORECASE))
        if count:
            present.add(node_id)
            nodes.append({
                "id": node_id, "label": label, "evidence_count": count,
            })
    edges = [
        {"from": src, "to": dst}
        for src, dst in _AUTH_EDGES
        if src in present and dst in present
    ]
    return {"nodes": nodes, "edges": edges}


# -- Subdomain permutations ----------------------------------------------

DEFAULT_SUBDOMAIN_WORDS = [
    "api", "app", "admin", "auth", "beta", "cdn", "dashboard", "dev",
    "docs", "graphql", "internal", "mail", "mobile", "portal", "rpc",
    "staging", "static", "test", "vault", "wallet", "ws", "www",
]


def subdomain_permutations(
    domain: str, words: list[str] | None = None
) -> list[str]:
    """Generate candidate subdomains from a domain and a word list."""
    base = domain.strip().lower().lstrip("*.")
    base = base.removeprefix("https://").removeprefix("http://")
    base = base.split("/")[0]
    if not base or "." not in base:
        return []
    candidates: set[str] = set()
    first_label = base.split(".")[0]
    rest = base[len(first_label) + 1:]
    for word in words or DEFAULT_SUBDOMAIN_WORDS:
        label = re.sub(r"[^a-z0-9\-]", "", str(word).strip().lower())
        if not label:
            continue
        candidates.add(f"{label}.{base}")
        if rest and "." in rest:
            candidates.add(f"{label}-{first_label}.{rest}")
            candidates.add(f"{first_label}-{label}.{rest}")
    candidates.discard(base)
    return sorted(candidates)


# -- Endpoint fuzzer -----------------------------------------------------

DEFAULT_WORDLIST = [
    "/admin", "/admin/login", "/api", "/api/docs", "/api/graphql",
    "/api/health", "/api/openapi.json", "/api/private", "/api/swagger",
    "/api/v1", "/api/v1/admin", "/api/v1/auth", "/api/v1/health",
    "/api/v1/users", "/api/v2", "/api/v2/admin", "/app", "/auth",
    "/auth/login", "/backup", "/backups", "/config", "/config.json",
    "/console", "/dashboard", "/debug", "/docs", "/env", "/graphql",
    "/graphiql", "/health", "/healthz", "/internal", "/login",
    "/metrics", "/openapi.json", "/openapi.yaml", "/phpinfo.php",
    "/private", "/register", "/robots.txt", "/rpc", "/server-status",
    "/sitemap.xml", "/staging", "/status", "/swagger", "/swagger-ui",
    "/swagger-ui.html", "/swagger.json", "/test", "/uploads",
    "/v1", "/v2", "/version", "/well-known/security.txt",
    "/.env", "/.env.local", "/.git/HEAD", "/.git/config",
    "/.well-known/openid-configuration", "/actuator", "/actuator/env",
    "/actuator/health", "/actuator/mappings", "/api/actuator/health",
    "/admin/config", "/admin/users", "/api/admin", "/api/debug",
    "/api/internal", "/api/metrics", "/api/status", "/api/version",
    "/backup.sql", "/db.sql", "/dump.sql", "/wp-admin", "/wp-login.php",
    "/xmlrpc.php", "/.svn/entries", "/.DS_Store", "/crossdomain.xml",
    "/security.txt", "/trace", "/api/trace",
]


class EndpointFuzzer:
    """Wordlist path prober. Refuses to run without authorized=True.

    Requests go through the HttpClient without scope exemption, so a
    scope-configured client rejects out-of-scope hosts before sending.
    """

    def __init__(
        self,
        http: HttpClient,
        scope: Any | None = None,
        wordlist: list[str] | None = None,
    ) -> None:
        self.http = http
        self.scope = scope
        self.wordlist = list(wordlist) if wordlist else list(DEFAULT_WORDLIST)

    def run(
        self, base_url: str, authorized: bool = False
    ) -> dict[str, Any]:
        if not authorized:
            raise PermissionError(
                "EndpointFuzzer.run requires authorized=True, set it only "
                "for targets you are authorized to test"
            )
        base = base_url.rstrip("/")
        if self.scope is not None:
            checker = getattr(
                self.scope, "is_url_in_scope", None
            ) or getattr(self.scope, "is_domain_in_scope", None)
            if checker is not None and not checker(base):
                raise ScopeViolation(f"fuzz target out of scope: {base!r}")
        hits: list[dict[str, Any]] = []
        errors = 0
        for path in self.wordlist:
            normalized = path if path.startswith("/") else "/" + path
            url = base + normalized
            try:
                response = self.http.get(url)
            except ScopeViolation:
                raise
            except Exception:
                errors += 1
                continue
            if response.status != 404:
                hits.append({
                    "path": normalized,
                    "url": url,
                    "status": response.status,
                    "content_length": len(response.body),
                    "content_type": response.headers.get(
                        "Content-Type", response.headers.get("content-type", "")
                    ),
                })
        return {
            "base_url": base,
            "authorized": True,
            "tested": len(self.wordlist),
            "hits": hits,
            "errors": errors,
        }


# -- External tool adapters ----------------------------------------------

def tool_status(name: str) -> dict[str, Any]:
    path = shutil.which(name)
    return {"name": name, "available": path is not None, "path": path}


def _unavailable(name: str) -> dict[str, Any]:
    return {
        "tool": name,
        "available": False,
        "error": "unavailable",
        "detail": f"{name} not found on PATH, install it to use this adapter",
        "hits": [],
    }


def run_ffuf(
    url: str,
    wordlist_path: str,
    authorized: bool = False,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Run ffuf with JSON output. URL should contain the FUZZ keyword."""
    status = tool_status("ffuf")
    if not status["available"]:
        return _unavailable("ffuf")
    if not authorized:
        return {"tool": "ffuf", "available": True,
                "error": "not_authorized", "hits": []}
    command = [
        status["path"], "-u", url, "-w", wordlist_path,
        "-of", "json", "-o", "/dev/stdout", "-s",
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"tool": "ffuf", "available": True, "error": "timeout",
                "hits": []}
    try:
        data = json.loads(completed.stdout)
    except ValueError:
        return {"tool": "ffuf", "available": True,
                "error": "invalid_json_output",
                "stderr": completed.stderr[:500], "hits": []}
    results = data.get("results") if isinstance(data, dict) else None
    hits = []
    for entry in results or []:
        if isinstance(entry, dict):
            hits.append({
                "url": entry.get("url"),
                "status": entry.get("status"),
                "length": entry.get("length"),
                "words": entry.get("words"),
            })
    return {"tool": "ffuf", "available": True, "hits": hits}


def run_nuclei(
    target: str,
    authorized: bool = False,
    templates: str | None = None,
    timeout: float = 300.0,
) -> dict[str, Any]:
    """Run nuclei with JSONL output against one target."""
    status = tool_status("nuclei")
    if not status["available"]:
        return _unavailable("nuclei")
    if not authorized:
        return {"tool": "nuclei", "available": True,
                "error": "not_authorized", "hits": []}
    command = [status["path"], "-u", target, "-jsonl", "-silent"]
    if templates:
        command.extend(["-t", templates])
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"tool": "nuclei", "available": True, "error": "timeout",
                "hits": []}
    hits = []
    for line in completed.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            info = entry.get("info") or {}
            hits.append({
                "template_id": entry.get("template-id"),
                "name": info.get("name"),
                "severity": info.get("severity"),
                "matched_at": entry.get("matched-at"),
            })
    return {"tool": "nuclei", "available": True, "hits": hits}


# -- ABI and Solidity surface --------------------------------------------

def map_abi(abi: Any) -> dict[str, Any]:
    """Map an ABI into functions, state readers, events, and unknowns.

    Modifiers are not present in an ABI, so they are reported as
    unknown rather than guessed. Privileged hints come from function
    names via sentinel.abi.
    """
    if isinstance(abi, str):
        abi = json.loads(abi)
    entries = abi.get("abi") if isinstance(abi, dict) else abi
    if not isinstance(entries, list):
        raise ValueError("ABI must be a list or an object with an 'abi' list")
    functions = [f.to_dict() for f in parse_abi(entries)]
    events: list[dict[str, Any]] = []
    errors: list[str] = []
    has_constructor = False
    has_fallback = False
    has_receive = False
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        kind = entry.get("type")
        if kind == "event":
            events.append({
                "name": entry.get("name"),
                "inputs": entry.get("inputs") or [],
                "anonymous": bool(entry.get("anonymous")),
            })
        elif kind == "error":
            errors.append(str(entry.get("name", "")))
        elif kind == "constructor":
            has_constructor = True
        elif kind == "fallback":
            has_fallback = True
        elif kind == "receive":
            has_receive = True
    return {
        "functions": functions,
        "state_readers": [f for f in functions if not f["is_write"]],
        "write_functions": [f for f in functions if f["is_write"]],
        "privileged_hints": [
            f["signature"] for f in functions if f["privileged_hint"]
        ],
        "events": events,
        "errors": errors,
        "has_constructor": has_constructor,
        "has_fallback": has_fallback,
        "has_receive": has_receive,
        "modifiers": "unknown_from_abi",
    }


_VISIBILITY = {"public", "external", "internal", "private"}
_MUTABILITY = {"view", "pure", "payable", "nonpayable", "virtual",
               "override", "immutable", "constant"}
_STATE_TYPES = (
    "address", "uint", "int", "bool", "bytes", "string", "mapping",
)


def _strip_solidity_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", source)


def map_solidity_surface(source: str) -> dict[str, Any]:
    """Regex surface map of Solidity source. Heuristic, not a compiler."""
    text = _strip_solidity_comments(source)
    contracts: list[dict[str, Any]] = []
    for match in re.finditer(
        r"\b(abstract\s+contract|contract|interface|library)\s+(\w+)"
        r"(?:\s+is\s+([^{]+))?\{",
        text,
    ):
        inherits = []
        if match.group(3):
            inherits = [
                part.strip().split("(")[0].strip()
                for part in match.group(3).split(",") if part.strip()
            ]
        contracts.append({
            "kind": match.group(1).replace("  ", " "),
            "name": match.group(2),
            "inherits": inherits,
        })

    functions: list[dict[str, Any]] = []
    for match in re.finditer(
        r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s*([^{;]*)[{;]", text
    ):
        tail = re.sub(r"returns\s*\([^)]*\)", "", match.group(3))
        tokens = re.findall(r"[A-Za-z_]\w*(?:\([^)]*\))?", tail)
        visibility = next(
            (t for t in tokens if t in _VISIBILITY), "default"
        )
        mutability = [t for t in tokens if t in _MUTABILITY]
        modifiers = [
            t.split("(")[0] for t in tokens
            if t.split("(")[0] not in _VISIBILITY
            and t.split("(")[0] not in _MUTABILITY
        ]
        functions.append({
            "name": match.group(1),
            "params": match.group(2).strip(),
            "visibility": visibility,
            "mutability": mutability,
            "modifiers": modifiers,
        })

    state_vars: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        match = re.match(
            r"(mapping\s*\([^;]*?\)|[A-Za-z_]\w*(?:\[\])?)\s+"
            r"((?:public|private|internal|constant|immutable|override)"
            r"(?:\s+(?:public|private|internal|constant|immutable))*)\s+"
            r"(\w+)\s*(?:=|;)",
            stripped,
        )
        if not match:
            continue
        var_type = match.group(1)
        if not (
            var_type.startswith(_STATE_TYPES)
            or var_type[0].isupper()
            or re.fullmatch(r"(u?int\d*|bytes\d+)", var_type)
        ):
            continue
        state_vars.append({
            "type": var_type,
            "visibility": match.group(2),
            "name": match.group(3),
        })

    events = [
        {"name": m.group(1), "params": m.group(2).strip()}
        for m in re.finditer(r"\bevent\s+(\w+)\s*\(([^)]*)\)\s*;", text)
    ]
    modifiers_defined = sorted(set(re.findall(
        r"\bmodifier\s+(\w+)\s*(?:\([^)]*\))?\s*\{", text
    )))
    imports = re.findall(r"""import\s+(?:[^"']*from\s+)?["']([^"']+)["']""",
                         text)

    external_calls: list[dict[str, Any]] = []
    dependencies: set[str] = set(imports)
    for contract in contracts:
        dependencies.update(contract["inherits"])
    for match in re.finditer(
        r"(\w+)\s*\.\s*(call|delegatecall|staticcall|transfer|"
        r"transferFrom|send)\s*(?:\{[^}]*\})?\s*\(",
        text,
    ):
        external_calls.append({
            "target": match.group(1), "kind": match.group(2),
        })
        dependencies.add(match.group(1))

    lowered = text.lower()
    governance_terms = [
        term for term in (
            "timelock", "governor", "governance", "proposal", "quorum",
            "votingdelay", "votingperiod", "getmindelay", "schedule",
            "accesscontrol", "ownable", "onlyowner", "multisig",
        )
        if term in lowered.replace("_", "").replace(" ", "")
        or term in lowered
    ]
    roles = sorted(set(re.findall(
        r"\b(only[A-Z]\w+|DEFAULT_ADMIN_ROLE|[A-Z][A-Z0-9_]*_ROLE)\b", text
    )))

    return {
        "contracts": contracts,
        "functions": functions,
        "state_vars": state_vars,
        "events": events,
        "modifiers_defined": modifiers_defined,
        "roles": roles,
        "external_calls": external_calls,
        "dependencies": sorted(dependencies),
        "imports": imports,
        "has_timelock": "timelock" in lowered or "getmindelay" in lowered,
        "has_governance": any(
            term in lowered for term in ("governor", "governance", "quorum")
        ),
        "governance_terms": sorted(set(governance_terms)),
    }


# -- Aggregate -----------------------------------------------------------

@dataclass
class SurfaceMap:
    js: dict[str, Any] = field(default_factory=dict)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    graphql: dict[str, Any] = field(default_factory=dict)
    auth_flows: dict[str, Any] = field(default_factory=dict)
    subdomains: list[str] = field(default_factory=list)
    abi: dict[str, Any] = field(default_factory=dict)
    solidity: dict[str, Any] = field(default_factory=dict)
    fuzz_hits: list[dict[str, Any]] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SurfaceMap":
        allowed = set(cls.__dataclass_fields__)  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in allowed})


def build_surface_map(
    js_text: str | None = None,
    openapi_spec: dict[str, Any] | None = None,
    graphql_data: Any | None = None,
    auth_texts: str | list[str] | dict[str, str] | None = None,
    domain: str | None = None,
    abi: Any | None = None,
    solidity_source: str | None = None,
) -> SurfaceMap:
    """Aggregate whichever local inputs are supplied into a SurfaceMap."""
    surface = SurfaceMap()
    if js_text:
        surface.js = extract_js_surface(js_text)
    if openapi_spec:
        surface.endpoints = parse_openapi(openapi_spec)
    if graphql_data is not None:
        surface.graphql = parse_graphql_schema(graphql_data)
    if auth_texts:
        surface.auth_flows = extract_auth_flows(auth_texts)
    if domain:
        surface.subdomains = subdomain_permutations(domain)
    if abi is not None:
        surface.abi = map_abi(abi)
    if solidity_source:
        surface.solidity = map_solidity_surface(solidity_source)
    return surface
