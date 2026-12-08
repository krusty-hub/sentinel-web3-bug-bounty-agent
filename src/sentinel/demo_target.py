"""Local demo target: a deliberately vulnerable fixture app.

Used only by `sentinel demo` so the full pipeline runs offline against a
target the operator owns. BOLA, BFLA, reflecting CORS, exposed debug path,
and GraphQL introspection are intentionally present.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKENS = {
    "demo-token-a": {"id": 1, "name": "alice", "role": "user"},
    "demo-token-b": {"id": 2, "name": "bob", "role": "user"},
}
USERS = {u["id"]: u for u in TOKENS.values()}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def _user(self) -> dict | None:
        auth = self.headers.get("Authorization", "")
        return TOKENS.get(auth.removeprefix("Bearer ").strip())

    def _send(self, status: int, body: object,
              content_type: str = "application/json") -> None:
        data = body if isinstance(body, bytes) else (
            json.dumps(body).encode() if not isinstance(body, str)
            else body.encode())
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        if path.startswith("/api/users/"):
            if not self._user():
                return self._send(401, {"error": "unauthorized"})
            uid = int(path.rsplit("/", 1)[1])
            user = USERS.get(uid)
            # BOLA: any authenticated user reads any user record.
            return self._send(200 if user else 404, user or {"error": "missing"})
        if path == "/api/admin":
            if not self._user():
                return self._send(401, {"error": "unauthorized"})
            # BFLA: ordinary users reach the admin endpoint.
            return self._send(200, {"admin": True, "users": list(USERS.values())})
        if path == "/.env":
            return self._send(200, "APP_ENV=demo\nDEBUG=true\n", "text/plain")
        if path == "/":
            return self._send(200, {"service": "sentinel-demo-target"})
        return self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path.split("?")[0] == "/graphql":
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            return self._send(200, {"data": {"__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [{"name": "Query", "kind": "OBJECT", "fields": [
                    {"name": "user", "args": [{"name": "id"}]}]},
                    {"name": "Mutation", "kind": "OBJECT", "fields": [
                        {"name": "claim", "args": []}]}]}}})
        return self._send(404, {"error": "not found"})


@contextmanager
def start_demo_target() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
