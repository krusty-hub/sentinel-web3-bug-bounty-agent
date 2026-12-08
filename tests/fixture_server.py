"""Deliberately vulnerable local fixture app for WEB2 hunter tests.

Stdlib http.server only, binds 127.0.0.1 on an ephemeral port.
All credentials and secrets here are fake fixture values.
"""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator
from urllib.parse import parse_qs, urlparse

TOKENS = {
    "token-user-a": {"id": 1, "name": "alice", "email": "alice@example.test", "role": "user"},
    "token-user-b": {"id": 2, "name": "bob", "email": "bob@example.test", "role": "user"},
    "token-admin": {"id": 99, "name": "root", "email": "root@example.test", "role": "admin"},
}
USERS = {u["id"]: u for u in TOKENS.values()}


class _Handler(BaseHTTPRequestHandler):
    server_version = "SentinelFixture/1.0"
    comments: list[str] = []

    def log_message(self, *args):  # keep test output clean
        pass

    # -- helpers ---------------------------------------------------------
    def _user(self):
        auth = self.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip()
        if not token:
            for part in self.headers.get("Cookie", "").split(";"):
                if "=" in part:
                    name, value = part.strip().split("=", 1)
                    if name in ("session", "token"):
                        token = value
        return TOKENS.get(token)

    def _send(self, status: int, body: bytes, content_type: str = "application/json"):
        self.send_response(status)
        origin = self.headers.get("Origin")
        if origin:  # vulnerable: reflect any origin, including null, with credentials
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj).encode())

    # -- routes ----------------------------------------------------------
    def do_HEAD(self):
        self._route()

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()

    def _route(self):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        user = self._user()

        if path == "/":
            return self._send(
                200,
                b'<html><script src="/app.js"></script>'
                b'<a href="/api/search?q=sentinel">search</a></html>',
                "text/html")
        if path == "/app.js":
            body = (
                'const publishableKey="pk_live_51H7qwertypublishablekey0000";'
                'const stripeSecret="sk_"+"live_"+"51H7qwertysecretkey00000000";'
                'fetch("/api/admin"); fetch("/api/search?query=1");'
                'const NEXT_PUBLIC_API_URL="https://example.test";'
                '\n//# sourceMappingURL=app.js.map\n').encode()
            return self._send(200, body, "application/javascript")
        if path == "/app.js.map":
            return self._json(200, {
                "version": 3,
                "sources": ["webpack://fixture/src/app.ts"],
                "sourcesContent": [
                    'fetch("/api/internal/config");'
                    'const VITE_PUBLIC_KEY="public-value-123456";'],
            })
        if path == "/admin":
            return self._send(
                200, b"<html><title>Admin dashboard</title>"
                b"<body>admin dashboard users config</body></html>",
                "text/html")
        if path == "/spa-admin":
            return self._send(
                200, b"<html><title>Fixture app</title><body>app shell</body></html>",
                "text/html")
        if path == "/.env":
            body = (b"DATABASE_URL=postgres://fixture:fixturepass@localhost/db\n"
                    b"SECRET_KEY=fixture-secret-value-123456\n"
                    b"API_KEY=fixture-api-key-abcdef\n")
            return self._send(200, body, "text/plain")
        if path == "/graphql":
            return self._json(200, {"data": {"__schema": {"queryType": {"name": "Query"},
                                                          "types": []}},
                                    "introspection": True})
        if path.startswith("/api/users/"):
            if not user:
                return self._json(401, {"error": "unauthorized"})
            try:
                target = USERS[int(path.rsplit("/", 1)[1])]
            except (ValueError, KeyError):
                return self._json(404, {"error": "not found"})
            # BOLA: any authenticated user reads any user record.
            return self._json(200, dict(target, owner=target["name"]))
        if path == "/api/admin":
            if not user:
                return self._json(401, {"error": "unauthorized"})
            # BFLA: no role check.
            return self._json(200, {"admin": True, "panel": "admin dashboard",
                                    "users": len(USERS)})
        if path == "/api/me":
            if not user:
                return self._json(401, {"error": "unauthorized"})
            return self._json(200, user)
        if path == "/api/search":
            q = (query.get("q") or [""])[0]
            if "'" in q and "AND '1'='2" in q:
                return self._json(200, {"results": []})
            if "'" in q and "AND '1'='1" in q:
                return self._json(200, {"results": [{"id": 1, "name": "sentinel"}]})
            if "'" in q:
                return self._json(500, {"error": "SQL syntax error near quote (sqlite)"})
            return self._json(200, {"results": [{"id": 1, "name": "sentinel"}]})
        if path == "/api/comments":
            if self.command == "POST":
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    data = json.loads(raw or b"{}")
                    text = str(data.get("comment") or data.get("body") or data.get("text") or "")
                except (ValueError, AttributeError):
                    text = raw.decode("utf-8", "replace")
                type(self).comments.append(text)
                return self._json(201, {"stored": True})
            # Stored marker rendered unescaped.
            html = "<html><body>" + "".join(
                f"<div class=comment>{c}</div>" for c in type(self).comments) + "</body></html>"
            return self._send(200, html.encode(), "text/html")
        if path == "/logout" and self.command in ("POST", "GET"):
            # Broken logout: token stays valid.
            return self._json(200, {"logged_out": True})
        return self._json(404, {"error": "not found"})


@contextmanager
def start_fixture_server() -> Iterator[str]:
    """Run the fixture in a thread; yield its base_url."""
    _Handler.comments = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
