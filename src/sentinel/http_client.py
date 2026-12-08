"""HTTP client with injectable transport, scope checks, and capture log.

The real transport uses urllib from the standard library. Tests inject a
callable transport with the same signature, so no network is needed to
exercise any client built on top of this module.
"""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlparse

from .scope import ScopeViolation

DEFAULT_USER_AGENTS = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) "
    "Gecko/20100101 Firefox/127.0",
]

_SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "api-key",
    "apikey", "x-auth-token", "proxy-authorization",
}


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    url: str = ""
    elapsed_ms: float = 0.0

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class Transport(Protocol):
    """Callable transport: (method, url, headers, body, timeout)."""

    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        ...


class UrllibTransport:
    """Real transport backed by urllib.request.

    HTTP error statuses are returned as responses, not raised, so callers
    can inspect 4xx and 5xx bodies. Connection level failures raise
    urllib.error.URLError.
    """

    def __call__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HttpResponse:
        request = urllib.request.Request(
            url, data=body, headers=dict(headers), method=method.upper()
        )
        start = time.monotonic()
        def read_all(stream: Any) -> bytes:
            try:
                return stream.read()
            except http.client.IncompleteRead as exc:
                return exc.partial or b""
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                payload = read_all(resp)
                return HttpResponse(
                    status=int(resp.status),
                    headers=dict(resp.headers.items()),
                    body=payload,
                    url=resp.geturl() or url,
                    elapsed_ms=(time.monotonic() - start) * 1000.0,
                )
        except urllib.error.HTTPError as exc:
            payload = read_all(exc) if exc.fp is not None else b""
            return HttpResponse(
                status=int(exc.code),
                headers=dict(exc.headers.items()) if exc.headers else {},
                body=payload,
                url=url,
                elapsed_ms=(time.monotonic() - start) * 1000.0,
            )


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Copy headers with credential-bearing values masked."""
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        out[key] = "***" if key.lower() in _SENSITIVE_HEADERS else value
    return out


class HttpClient:
    """Scope-aware, rate-limited HTTP client with a redacted capture log.

    Scope enforcement: when ``scope`` is given and ``scope_exempt`` is
    False, the URL must pass the scope check or ScopeViolation is raised
    before any request is sent. Passive third-party APIs (crt.sh,
    explorers, and similar) pass ``scope_exempt=True`` because the request
    goes to the third party, not to the target. Direct target requests
    must never use the exemption.

    The scope object may expose ``is_url_in_scope(url)`` or, as the
    existing sentinel.scope.Scope does, ``is_domain_in_scope(url)``.
    The rate limiter may expose ``acquire(host)`` or, as the existing
    sentinel.ratelimit.RateLimiter does, ``wait(host)``.
    """

    def __init__(
        self,
        transport: Transport | None = None,
        rate_limiter: Any | None = None,
        scope: Any | None = None,
        user_agents: list[str] | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.transport: Transport = transport or UrllibTransport()
        self.rate_limiter = rate_limiter
        self.scope = scope
        self.user_agents = list(user_agents) if user_agents else list(
            DEFAULT_USER_AGENTS
        )
        self.timeout = timeout
        self._ua_index = 0
        self.capture_log: list[dict[str, Any]] = []
        # Alias so callers can use whichever name reads better.
        self.log = self.capture_log

    def _check_scope(self, url: str, scope_exempt: bool) -> None:
        if self.scope is None or scope_exempt:
            return
        checker = getattr(self.scope, "is_url_in_scope", None)
        if checker is None:
            checker = getattr(self.scope, "is_domain_in_scope", None)
        if checker is None:
            raise ScopeViolation(
                "scope object has no is_url_in_scope or is_domain_in_scope"
            )
        if not checker(url):
            raise ScopeViolation(f"url out of scope: {url!r}")

    def _acquire_rate_limit(self, url: str) -> None:
        if self.rate_limiter is None:
            return
        host = urlparse(url).hostname or url
        acquire = getattr(self.rate_limiter, "acquire", None)
        if callable(acquire):
            acquire(host)
            return
        wait = getattr(self.rate_limiter, "wait", None)
        if callable(wait):
            wait(host)

    def _next_user_agent(self) -> str:
        agent = self.user_agents[self._ua_index % len(self.user_agents)]
        self._ua_index += 1
        return agent

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: bytes | str | None = None,
        json_body: Any | None = None,
        scope_exempt: bool = False,
        timeout: float | None = None,
    ) -> HttpResponse:
        self._check_scope(url, scope_exempt)
        final_headers: dict[str, str] = dict(headers or {})
        if not any(k.lower() == "user-agent" for k in final_headers):
            final_headers["User-Agent"] = self._next_user_agent()
        payload: bytes | None
        if json_body is not None:
            payload = json.dumps(json_body).encode("utf-8")
            if not any(k.lower() == "content-type" for k in final_headers):
                final_headers["Content-Type"] = "application/json"
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        else:
            payload = body
        self._acquire_rate_limit(url)
        try:
            response = self.transport(
                method.upper(),
                url,
                final_headers,
                payload,
                self.timeout if timeout is None else timeout,
            )
        except Exception as exc:
            self.capture_log.append({
                "method": method.upper(),
                "url": url,
                "status": None,
                "headers": redact_headers(final_headers),
                "elapsed_ms": None,
                "error": f"{type(exc).__name__}: {exc}",
            })
            raise
        self.capture_log.append({
            "method": method.upper(),
            "url": url,
            "status": response.status,
            "headers": redact_headers(final_headers),
            "elapsed_ms": response.elapsed_ms,
        })
        return response

    def get(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("POST", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> HttpResponse:
        return self.request("HEAD", url, **kwargs)
