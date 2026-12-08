"""Scope enforcing egress proxy.

All outbound HTTP traffic from tools and agents can be funnelled
through this proxy: requests to hosts inside the SENTINEL scope are
forwarded, everything else is refused with 403 before any connection
is made, and every decision is written to an audit log. CONNECT is
supported for HTTPS tunnelling, with the same allowlist check first.

Run standalone with SENTINEL_SCOPE pointing at a scope file and
SENTINEL_PROXY_PORT choosing the listen port (default 8080).
"""

from __future__ import annotations

import http.client
import http.server
import json
import os
import select
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_HOP_HEADERS = {
    "connection", "proxy-connection", "keep-alive", "te", "trailer",
    "transfer-encoding", "upgrade", "proxy-authorization",
}


def _clean_host(host: str) -> str:
    value = str(host).strip().lower()
    if "://" in value:
        value = urlparse(value).hostname or ""
    elif value.startswith("["):
        value = value[1:].split("]", 1)[0]
    else:
        value = value.split("/")[0].split(":")[0]
    return value.rstrip(".")


def _domain_matches(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    if pattern.startswith("*."):
        base = pattern[2:]
        return host != base and host.endswith("." + base)
    return host == pattern or host.endswith("." + pattern)


class ScopeEgressProxy:
    """HTTP proxy that only forwards to in scope hosts.

    ``scope`` may be a Scope object (anything with is_domain_in_scope),
    an object with a domains attribute, or a plain list of allowed
    domains. ``allowed_hosts`` adds extra exact or wildcard entries on
    top of the scope, for local fixtures and tooling endpoints.
    """

    def __init__(self, scope: Any | None = None,
                 allowed_hosts: list[str] | None = None,
                 audit_log_path: str | Path | None = None,
                 upstream_timeout: float = 15.0) -> None:
        self.scope = scope
        self.allowed_hosts = [str(h).lower() for h in (allowed_hosts or [])]
        self.audit_log_path = Path(audit_log_path) if audit_log_path else None
        self.upstream_timeout = float(upstream_timeout)
        self.audit_log: list[dict[str, Any]] = []
        self._audit_lock = threading.Lock()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host: str | None = None
        self.port: int | None = None

    # -- allowlist ------------------------------------------------------------
    def check_host(self, host: str) -> bool:
        """True when ``host`` (optionally host:port or URL) may be reached."""
        cleaned = _clean_host(host)
        if not cleaned:
            return False
        if any(_domain_matches(cleaned, allowed)
               for allowed in self.allowed_hosts):
            return True
        scope = self.scope
        if scope is None:
            return False
        checker = getattr(scope, "is_domain_in_scope", None)
        if callable(checker):
            return bool(checker(cleaned))
        domains = getattr(scope, "domains", None)
        if domains is None and isinstance(scope, (list, tuple, set)):
            domains = list(scope)
        if domains:
            excluded = getattr(scope, "excluded_domains", []) or []
            if any(_domain_matches(cleaned, str(ex)) for ex in excluded):
                return False
            return any(_domain_matches(cleaned, str(d)) for d in domains)
        return False

    def _audit(self, method: str, host: str, port: int | None,
               allowed: bool, reason: str = "") -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "method": method,
            "host": host,
            "port": port,
            "allowed": allowed,
            "reason": reason,
        }
        with self._audit_lock:
            self.audit_log.append(entry)
            if self.audit_log_path is not None:
                with self.audit_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry) + "\n")

    # -- server lifecycle -------------------------------------------------------
    def _make_server(self, host: str,
                     port: int) -> http.server.ThreadingHTTPServer:
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "SentinelEgressProxy/1.0"

            def log_message(self, format: str, *args: Any) -> None:
                pass  # decisions go to the audit log, not stderr

            def do_GET(self) -> None:
                self._handle_http()

            def do_POST(self) -> None:
                self._handle_http()

            def do_PUT(self) -> None:
                self._handle_http()

            def do_PATCH(self) -> None:
                self._handle_http()

            def do_DELETE(self) -> None:
                self._handle_http()

            def do_HEAD(self) -> None:
                self._handle_http()

            def do_OPTIONS(self) -> None:
                self._handle_http()

            def do_CONNECT(self) -> None:
                self._handle_connect()

            # -- plain HTTP forwarding -------------------------------------
            def _handle_http(self) -> None:
                parsed = urlparse(self.path)
                if parsed.hostname:
                    scheme = (parsed.scheme or "http").lower()
                    host = parsed.hostname
                    port = parsed.port or (443 if scheme == "https" else 80)
                    target = parsed.path or "/"
                    if parsed.query:
                        target += "?" + parsed.query
                else:
                    host_header = self.headers.get("Host", "")
                    host = _clean_host(host_header)
                    port = 80
                    if ":" in host_header:
                        try:
                            port = int(host_header.rsplit(":", 1)[1])
                        except ValueError:
                            port = 80
                    scheme = "http"
                    target = self.path or "/"

                if not proxy.check_host(host):
                    proxy._audit(self.command, host, port, False,
                                 "host not in scope")
                    self._refuse(host)
                    return

                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length > 0 else None
                headers = {
                    key: value for key, value in self.headers.items()
                    if key.lower() not in _HOP_HEADERS
                    and key.lower() != "host"
                }
                headers["Host"] = host if port in (80, 443) \
                    else f"{host}:{port}"
                connection_cls = (
                    http.client.HTTPSConnection if scheme == "https"
                    else http.client.HTTPConnection)
                upstream = connection_cls(
                    host, port, timeout=proxy.upstream_timeout)
                try:
                    upstream.request(self.command, target, body=body,
                                     headers=headers)
                    response = upstream.getresponse()
                    payload = response.read()
                except OSError as exc:
                    proxy._audit(self.command, host, port, True,
                                 f"upstream error: {exc}")
                    self._send_simple(502, f"upstream error: {exc}")
                    return
                finally:
                    upstream.close()
                proxy._audit(self.command, host, port, True, "forwarded")
                self.send_response(response.status, response.reason)
                for key, value in response.getheaders():
                    if key.lower() in _HOP_HEADERS \
                            or key.lower() == "content-length":
                        continue
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            # -- CONNECT tunnelling ------------------------------------------
            def _handle_connect(self) -> None:
                authority = self.path
                if ":" in authority:
                    host, _, port_text = authority.rpartition(":")
                    try:
                        port = int(port_text)
                    except ValueError:
                        port = 443
                else:
                    host, port = authority, 443
                host = _clean_host(host)
                if not proxy.check_host(host):
                    proxy._audit("CONNECT", host, port, False,
                                 "host not in scope")
                    self._refuse(host)
                    return
                try:
                    upstream = socket.create_connection(
                        (host, port), timeout=proxy.upstream_timeout)
                except OSError as exc:
                    proxy._audit("CONNECT", host, port, True,
                                 f"upstream error: {exc}")
                    self._send_simple(502, f"upstream error: {exc}")
                    return
                proxy._audit("CONNECT", host, port, True, "tunnel opened")
                self.send_response(200, "Connection Established")
                self.end_headers()
                self._tunnel(upstream)

            def _tunnel(self, upstream: socket.socket) -> None:
                client = self.connection
                sockets = [client, upstream]
                try:
                    while True:
                        readable, _, _ = select.select(sockets, [], [], 60)
                        if not readable:
                            break
                        for sock in readable:
                            data = sock.recv(65536)
                            if not data:
                                return
                            other = upstream if sock is client else client
                            other.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        upstream.close()
                    except OSError:
                        pass
                    self.close_connection = True

            # -- helpers -------------------------------------------------------
            def _refuse(self, host: str) -> None:
                self._send_simple(
                    403, f"egress to {host} refused: host not in scope")

            def _send_simple(self, status: int, message: str) -> None:
                payload = (message + "\n").encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

        server = http.server.ThreadingHTTPServer((host, port), Handler)
        server.daemon_threads = True
        return server

    def serve_in_thread(self, host: str = "127.0.0.1",
                        port: int = 0) -> tuple[threading.Thread, int]:
        """Start serving in a background thread; returns (thread, port)."""
        if self._server is not None:
            raise RuntimeError("proxy is already running")
        self._server = self._make_server(host, port)
        self.host = host
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="sentinel-egress-proxy", daemon=True)
        self._thread.start()
        return self._thread, self.port

    def run(self, host: str = "127.0.0.1", port: int = 8080) -> None:
        """Serve in the foreground until interrupted."""
        if self._server is not None:
            raise RuntimeError("proxy is already running")
        self._server = self._make_server(host, port)
        self.host = host
        self.port = int(self._server.server_address[1])
        try:
            self._server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    close = shutdown

    def __enter__(self) -> "ScopeEgressProxy":
        return self

    def __exit__(self, *exc: object) -> None:
        self.shutdown()


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: SENTINEL_SCOPE file, SENTINEL_PROXY_PORT port."""
    args = list(argv or [])
    scope_path = args[0] if args else os.environ.get("SENTINEL_SCOPE", "")
    if not scope_path:
        print("SENTINEL_SCOPE must point at a scope file")
        return 2
    from .scope import parse_scope_file
    scope = parse_scope_file(scope_path)
    host = os.environ.get("SENTINEL_PROXY_HOST", "127.0.0.1")
    port = int(os.environ.get("SENTINEL_PROXY_PORT")
               or os.environ.get("SENTINEL_EGRESS_PORT")
               or "8080")
    audit_path = os.environ.get("SENTINEL_PROXY_AUDIT_LOG") or None
    proxy = ScopeEgressProxy(scope, audit_log_path=audit_path)
    print(f"egress proxy listening on {host}:{port} "
          f"for scope {scope.name!r} domains {scope.domains}")
    proxy.run(host=host, port=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
