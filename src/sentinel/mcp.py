"""Model Context Protocol support over stdio JSON-RPC 2.0.

MCPClient spawns an MCP server subprocess (Burp, Etherscan, Foundry,
browser, or anything else speaking the protocol) and talks newline
delimited JSON-RPC 2.0 to it. MCPServer exposes SENTINEL's own tools
(scope_check, tig_export, memory_search) the same way, with a pure
handle_request function so the protocol logic is testable in process.
"""

from __future__ import annotations

import json
import os
import select
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, TextIO

PROTOCOL_VERSION = "2024-11-05"

# Example server definitions. These are templates: the commands are the
# conventional launcher names, but nothing here claims the servers are
# installed. Point command at a real installation before enabling one.
EXAMPLE_MCP_CONFIG: dict[str, Any] = {
    "servers": {
        "burp": {
            "command": ["burp-mcp-server"],
            "env": {"BURP_API_URL": "http://127.0.0.1:1337"},
            "description": "Burp Suite proxy and scanner tools",
        },
        "etherscan": {
            "command": ["etherscan-mcp-server"],
            "env": {"ETHERSCAN_API_KEY": ""},
            "description": "Contract source, ABI and transaction lookups",
        },
        "foundry": {
            "command": ["foundry-mcp-server"],
            "env": {},
            "description": "Forge build, test and fork execution",
        },
        "browser": {
            "command": ["browser-mcp-server"],
            "env": {},
            "description": "Headless browser navigation and inspection",
        },
    }
}


class MCPError(Exception):
    """Raised for transport failures and JSON-RPC error responses."""

    def __init__(self, message: str, code: int | None = None) -> None:
        super().__init__(message)
        self.code = code


def load_mcp_config(path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    """Load MCP server definitions as {name: config}.

    With no path, the bundled example config is returned. A config file
    may use a top level "servers" or "mcpServers" mapping, or a bare
    mapping of name to config. Each returned config carries its name.
    """
    if path is None:
        raw: Any = json.loads(json.dumps(EXAMPLE_MCP_CONFIG))
    else:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        servers = raw.get("servers") or raw.get("mcpServers") or raw
    else:
        raise ValueError("MCP config must be a JSON object")
    if not isinstance(servers, dict):
        raise ValueError("MCP config servers must be an object")
    config: dict[str, dict[str, Any]] = {}
    for name, entry in servers.items():
        if not isinstance(entry, dict):
            raise ValueError(f"MCP server {name!r} config must be an object")
        normalised = dict(entry)
        normalised.setdefault("name", name)
        command = normalised.get("command")
        if isinstance(command, str):
            normalised["command"] = shlex.split(command)
        config[str(name)] = normalised
    return config


class MCPClient:
    """Stdio JSON-RPC 2.0 client for one MCP server.

    Config: {name, command (list or string), env (dict), cwd, timeout}.
    The server process environment is the current environment overlaid
    with config env. Use as a context manager or call close().
    """

    def __init__(self, config: dict[str, Any]) -> None:
        self.name = str(config.get("name", "mcp-server"))
        command = config.get("command")
        if isinstance(command, str):
            command = shlex.split(command)
        if not command or not isinstance(command, (list, tuple)):
            raise ValueError(
                f"MCP server {self.name!r} config requires a command list")
        self.command = [str(part) for part in command]
        self.env = {str(k): str(v)
                    for k, v in (config.get("env") or {}).items()}
        self.cwd = config.get("cwd")
        self.timeout = float(config.get("timeout", 30.0))
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 0
        self.server_info: dict[str, Any] = {}

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> "MCPClient":
        if self._proc is not None:
            return self
        env = {**os.environ, **self.env}
        try:
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
                env=env,
                cwd=self.cwd,
            )
        except OSError as exc:
            raise MCPError(
                f"cannot start MCP server {self.name!r} "
                f"({self.command[0]}): {exc}") from exc
        result = self._request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "sentinel", "version": "1.0"},
        })
        self.server_info = result if isinstance(result, dict) else {}
        self._notify("notifications/initialized", {})
        return self

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        finally:
            if proc.stdout:
                try:
                    proc.stdout.close()
                except OSError:
                    pass

    def __enter__(self) -> "MCPClient":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- protocol -------------------------------------------------------------
    def _send(self, payload: dict[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise MCPError(f"MCP server {self.name!r} is not started")
        if self._proc.poll() is not None:
            raise MCPError(
                f"MCP server {self.name!r} exited with code "
                f"{self._proc.returncode}")
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def _read_message(self) -> dict[str, Any]:
        assert self._proc is not None and self._proc.stdout is not None
        ready, _, _ = select.select(
            [self._proc.stdout], [], [], self.timeout)
        if not ready:
            raise MCPError(
                f"MCP server {self.name!r} did not respond within "
                f"{self.timeout}s")
        line = self._proc.stdout.readline()
        if not line:
            raise MCPError(
                f"MCP server {self.name!r} closed its output stream")
        try:
            message = json.loads(line)
        except ValueError as exc:
            raise MCPError(
                f"MCP server {self.name!r} sent invalid JSON: "
                f"{line.strip()[:200]!r}") from exc
        if not isinstance(message, dict):
            raise MCPError(f"MCP server {self.name!r} sent a non object")
        return message

    def _request(self, method: str, params: dict[str, Any]) -> Any:
        self._next_id += 1
        request_id = self._next_id
        self._send({"jsonrpc": "2.0", "id": request_id,
                    "method": method, "params": params})
        while True:
            message = self._read_message()
            if "id" not in message:
                continue  # server notification; not our response
            if message["id"] != request_id:
                continue
            if "error" in message and message["error"]:
                error = message["error"]
                if isinstance(error, dict):
                    raise MCPError(str(error.get("message", error)),
                                   code=error.get("code"))
                raise MCPError(str(error))
            return message.get("result")

    def ping(self) -> Any:
        return self._request("ping", {})

    def list_tools(self) -> list[dict[str, Any]]:
        result = self._request("tools/list", {})
        if isinstance(result, dict):
            tools = result.get("tools", [])
            return tools if isinstance(tools, list) else []
        return []

    def call_tool(self, name: str,
                  args: dict[str, Any] | None = None) -> dict[str, Any]:
        result = self._request(
            "tools/call", {"name": name, "arguments": dict(args or {})})
        return result if isinstance(result, dict) else {"result": result}


# -- SENTINEL as an MCP server ----------------------------------------------

_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "scope_check",
        "description": "Check whether a host or URL is inside the "
                       "configured SENTINEL scope.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string",
                         "description": "Hostname or URL to check"},
            },
            "required": ["host"],
        },
    },
    {
        "name": "tig_export",
        "description": "Export the Target Intelligence Graph as JSON.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "memory_search",
        "description": "Search remembered findings by similarity.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "k": {"type": "integer", "default": 5},
            },
            "required": ["query"],
        },
    },
]


def _tool_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text",
                     "text": json.dumps(payload, indent=2, default=str)}],
        "structuredContent": payload if isinstance(payload, dict)
        else {"result": payload},
        "isError": is_error,
    }


class MCPServer:
    """Expose SENTINEL tools over MCP stdio JSON-RPC 2.0.

    Dependencies are injected: a Scope (or scope like object), a TIG and
    a MemoryStore. Tools whose dependency is missing return an MCP error
    result instead of crashing the server.
    """

    def __init__(self, scope: Any | None = None, tig: Any | None = None,
                 memory_store: Any | None = None,
                 name: str = "sentinel") -> None:
        self.scope = scope
        self.tig = tig
        self.memory_store = memory_store
        self.name = name

    # -- tools ----------------------------------------------------------------
    def _scope_check(self, args: dict[str, Any]) -> dict[str, Any]:
        host = str(args.get("host") or args.get("url")
                   or args.get("domain") or "")
        if not host:
            return _tool_result({"error": "host argument is required"},
                                is_error=True)
        scope = self.scope
        if scope is None and isinstance(args.get("scope"), dict):
            from .scope import Scope
            data = args["scope"]
            scope = Scope(
                name=str(data.get("name", "unnamed")),
                domains=[str(d) for d in data.get("domains", [])],
                excluded_domains=[str(d) for d in
                                  data.get("excluded_domains", [])],
            )
        if scope is None:
            return _tool_result(
                {"error": "no scope configured on this server"},
                is_error=True)
        in_scope = bool(scope.is_domain_in_scope(host))
        return _tool_result({"host": host, "in_scope": in_scope})

    def _tig_export(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.tig is None:
            return _tool_result(
                {"error": "no TIG configured on this server"},
                is_error=True)
        return _tool_result(self.tig.export())

    def _memory_search(self, args: dict[str, Any]) -> dict[str, Any]:
        if self.memory_store is None:
            return _tool_result(
                {"error": "no memory store configured on this server"},
                is_error=True)
        query = str(args.get("query") or args.get("text") or "")
        if not query:
            return _tool_result({"error": "query argument is required"},
                                is_error=True)
        k = int(args.get("k", 5))
        matches = self.memory_store.search_similar(query, k=k)
        return _tool_result({"query": query, "matches": matches})

    def call_tool(self, name: str,
                  args: dict[str, Any] | None = None) -> dict[str, Any]:
        handlers = {
            "scope_check": self._scope_check,
            "tig_export": self._tig_export,
            "memory_search": self._memory_search,
        }
        handler = handlers.get(name)
        if handler is None:
            return _tool_result({"error": f"unknown tool: {name}"},
                                is_error=True)
        try:
            return handler(dict(args or {}))
        except Exception as exc:
            return _tool_result({"error": str(exc)}, is_error=True)

    # -- protocol ---------------------------------------------------------------
    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Pure JSON-RPC dispatch. Notifications return None."""
        if not isinstance(request, dict) \
                or request.get("jsonrpc") != "2.0" \
                or "method" not in request:
            return {"jsonrpc": "2.0", "id": request.get("id")
                    if isinstance(request, dict) else None,
                    "error": {"code": -32600,
                              "message": "Invalid Request"}}
        method = str(request["method"])
        params = request.get("params") or {}
        if "id" not in request:
            return None  # notification, no response
        request_id = request["id"]

        if method == "initialize":
            result: Any = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.name, "version": "1.0"},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": [dict(tool) for tool in _TOOL_SCHEMAS]}
        elif method == "tools/call":
            if not isinstance(params, dict) or "name" not in params:
                return {"jsonrpc": "2.0", "id": request_id,
                        "error": {"code": -32602,
                                  "message": "tools/call requires a name"}}
            result = self.call_tool(str(params["name"]),
                                    params.get("arguments") or {})
        else:
            return {"jsonrpc": "2.0", "id": request_id,
                    "error": {"code": -32601,
                              "message": f"Method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    def serve_stdio(self, stdin: TextIO | None = None,
                    stdout: TextIO | None = None) -> None:
        """Serve newline delimited JSON-RPC until stdin closes."""
        source = stdin if stdin is not None else sys.stdin
        sink = stdout if stdout is not None else sys.stdout
        for line in source:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except ValueError:
                response: dict[str, Any] | None = {
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": "Parse error"},
                }
            else:
                response = self.handle_request(request)
            if response is not None:
                sink.write(json.dumps(response) + "\n")
                sink.flush()


def main() -> int:
    """Run the SENTINEL MCP server on stdio (scope from SENTINEL_SCOPE)."""
    scope = None
    scope_path = os.environ.get("SENTINEL_SCOPE", "")
    if scope_path:
        from .scope import parse_scope_file
        scope = parse_scope_file(scope_path)
    MCPServer(scope=scope).serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
