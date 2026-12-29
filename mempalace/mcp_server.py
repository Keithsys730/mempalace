"""Zero-dependency MCP JSON-RPC 2.0 stdio server for MemPalace.

Exposes `palace://` memory resources and 8 decision/search/integrity tools over
newline-delimited JSON-RPC 2.0 on stdin/stdout so any MCP-capable host
(Antigravity, Claude Code, Codex, Cursor) can query MemPalace natively.

Strict stdio hygiene: NEVER print logs or diagnostics to stdout — stdout is
reserved exclusively for JSON-RPC 2.0 responses.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from typing import Any, Dict, List, Optional, TextIO

from .core import MemPalaceError, MemoryPalace
from .models import ContextLevel

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "mempalace"
SERVER_VERSION = "0.1.0"

_TIER_ENUM = ["L0", "L1", "L2"]
_CONTEXT_URIS = {
    "palace://context/L0": ContextLevel.L0,
    "palace://context/L1": ContextLevel.L1,
    "palace://context/L2": ContextLevel.L2,
}


def _jsonrpc_ok(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _tool_result(payload: Any) -> Dict[str, Any]:
    return {
        "content": [
            {"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}
        ],
        "isError": False,
    }


def _tool_error(message: str) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    }


def _require_str(args: Dict[str, Any], key: str) -> str:
    if key not in args:
        raise ValueError(f"Missing required string argument: {key!r}")
    val = args[key]
    if not isinstance(val, str):
        raise ValueError(f"Argument {key!r} must be a string")
    return val


def _optional_str(args: Dict[str, Any], key: str, default: str) -> str:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, str):
        raise ValueError(f"Argument {key!r} must be a string")
    return val


def _require_positive_int(args: Dict[str, Any], key: str, default: int) -> int:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise ValueError(f"Argument {key!r} must be an integer >= 1")
    return val


class MemPalaceMCPServer:
    """Standard MCP JSON-RPC 2.0 server backed by a local MemPalace store."""

    def __init__(self, store_dir: str) -> None:
        self.store_dir = store_dir
        self.palace = MemoryPalace(store_dir=store_dir)

    def list_resources(self) -> List[Dict[str, Any]]:
        self.palace.reload_if_changed()
        resources: List[Dict[str, Any]] = [
            {
                "uri": "palace://context/L0",
                "name": "Context L0",
                "description": "Compact L0 abstract context envelope",
                "mimeType": "application/json",
            },
            {
                "uri": "palace://context/L1",
                "name": "Context L1",
                "description": "Structured L1 overview context envelope",
                "mimeType": "application/json",
            },
            {
                "uri": "palace://context/L2",
                "name": "Context L2",
                "description": "Full L2 detail context envelope",
                "mimeType": "application/json",
            },
            {
                "uri": "palace://rules",
                "name": "Immutable Rules",
                "description": "Layer 1 immutable rules directory",
                "mimeType": "application/json",
            },
            {
                "uri": "palace://topology",
                "name": "Workspace Topology",
                "description": "Layer 2 workspace topology directory",
                "mimeType": "application/json",
            },
            {
                "uri": "palace://decisions/stack",
                "name": "Active Decision Stack",
                "description": "Layer 3 active decision frames",
                "mimeType": "application/json",
            },
            {
                "uri": "palace://decisions/dead_ends",
                "name": "Dead Ends Pool",
                "description": "Layer 3 recorded dead-end lessons",
                "mimeType": "application/json",
            },
        ]
        for rule in self.palace._immutable_rules.values():
            resources.append(
                {
                    "uri": f"palace://rules/{rule.rule_id}",
                    "name": f"Rule {rule.rule_id}",
                    "description": f"[{rule.category}] {rule.description}",
                    "mimeType": "application/json",
                }
            )
        for node in self.palace._topology.values():
            resources.append(
                {
                    "uri": f"palace://topology/{node.name}",
                    "name": f"Topology {node.name}",
                    "description": f"{node.node_type} at {node.path}",
                    "mimeType": "application/json",
                }
            )
        return resources

    def read_resource(self, uri: str) -> Dict[str, Any]:
        self.palace.reload_if_changed()
        if uri in _CONTEXT_URIS:
            payload: Any = self.palace.get_tiered_context(level=_CONTEXT_URIS[uri])
        else:
            payload = self.palace.resolve_uri(uri, level=ContextLevel.L1)
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(payload, ensure_ascii=False, indent=2),
                }
            ]
        }

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "palace_context",
                "description": "Return tiered MemPalace context envelope (L0/L1/L2).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "level": {
                            "type": "string",
                            "enum": _TIER_ENUM,
                            "default": "L1",
                        }
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "palace_search",
                "description": "Search across all MemPalace layers using SQLite FTS5 BM25 or substring match.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "mode": {
                            "type": "string",
                            "enum": ["fts", "substring"],
                            "default": "fts",
                        },
                        "level": {
                            "type": "string",
                            "enum": _TIER_ENUM,
                            "default": "L1",
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "default": 20,
                        },
                    },
                    "required": ["query"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "palace_ls",
                "description": "List virtual directory entries under a palace:// URI.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "uri": {"type": "string", "default": "palace://"},
                        "level": {
                            "type": "string",
                            "enum": _TIER_ENUM,
                            "default": "L0",
                        },
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "palace_view",
                "description": "Resolve and view a specific palace:// URI node.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "uri": {"type": "string"},
                        "level": {
                            "type": "string",
                            "enum": _TIER_ENUM,
                            "default": "L1",
                        },
                    },
                    "required": ["uri"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "palace_push_decision",
                "description": "Push a decision frame onto Layer 3 decision stack (emits DECISION_PUSHED).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "topic": {"type": "string"},
                        "verdict": {"type": "string"},
                        "rationale": {"type": "string"},
                        "actor": {"type": "string", "default": "mcp-client"},
                    },
                    "required": ["topic", "verdict", "rationale"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "palace_pop_decision",
                "description": "Pop the top decision frame from Layer 3 stack (emits DECISION_POPPED).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "reason": {"type": "string", "default": "Popped decision"},
                        "actor": {"type": "string", "default": "mcp-client"},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "palace_record_dead_end",
                "description": "Record an explored dead-end lesson in Layer 3.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "reason": {"type": "string", "default": ""},
                        "actor": {"type": "string", "default": "mcp-client"},
                    },
                    "required": ["path"],
                    "additionalProperties": False,
                },
            },
            {
                "name": "palace_verify_integrity",
                "description": "Verify SHA-256 hash chain and monotonic sequence integrity.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            },
        ]

    def call_tool(
        self, name: str, arguments: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        args = arguments or {}
        try:
            self.palace.reload_if_changed()
            if name == "palace_context":
                level = ContextLevel(_optional_str(args, "level", "L1"))
                return _tool_result(self.palace.get_tiered_context(level=level))

            if name == "palace_search":
                query = _require_str(args, "query")
                mode = _optional_str(args, "mode", "fts")
                level = ContextLevel(_optional_str(args, "level", "L1"))
                limit = _require_positive_int(args, "limit", 20)
                if mode == "fts":
                    matches = self.palace.search_fts(
                        query=query, level=level, limit=limit
                    )
                elif mode == "substring":
                    matches = self.palace.find(query=query, level=level)[:limit]
                else:
                    raise ValueError(f"Unsupported search mode: {mode!r}")
                return _tool_result(matches)

            if name == "palace_ls":
                uri = _optional_str(args, "uri", "palace://")
                level = ContextLevel(_optional_str(args, "level", "L0"))
                return _tool_result(self.palace.ls(uri=uri, level=level))

            if name == "palace_view":
                uri = _require_str(args, "uri")
                level = ContextLevel(_optional_str(args, "level", "L1"))
                return _tool_result(self.palace.resolve_uri(uri=uri, level=level))

            if name == "palace_push_decision":
                frame = self.palace.push_decision(
                    topic=_require_str(args, "topic"),
                    verdict=_require_str(args, "verdict"),
                    rationale=_require_str(args, "rationale"),
                    decided_by=_optional_str(args, "actor", "mcp-client"),
                )
                return _tool_result(frame.model_dump())

            if name == "palace_pop_decision":
                frame = self.palace.pop_decision(
                    reason=_optional_str(args, "reason", "Popped decision"),
                    actor=_optional_str(args, "actor", "mcp-client"),
                )
                return _tool_result(frame.model_dump() if frame is not None else None)

            if name == "palace_record_dead_end":
                path_val = _require_str(args, "path")
                self.palace.record_dead_end(
                    path=path_val,
                    reason=_optional_str(args, "reason", ""),
                    actor=_optional_str(args, "actor", "mcp-client"),
                )
                return _tool_result(
                    {"status": "recorded", "path": path_val}
                )

            if name == "palace_verify_integrity":
                return _tool_result(self.palace.verify_chain_integrity())

            return _tool_error(f"Unknown tool: {name}")
        except (KeyError, ValueError, TypeError, sqlite3.Error, MemPalaceError) as exc:
            return _tool_error(str(exc))

    def handle_message(self, msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Dispatch a single decoded JSON-RPC 2.0 request/notification."""
        if not isinstance(msg, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request")

        has_id = "id" in msg
        req_id = msg.get("id")
        if msg.get("jsonrpc") != "2.0":
            return (
                _jsonrpc_error(req_id, -32600, "Invalid Request: jsonrpc must be '2.0'")
                if has_id
                else None
            )

        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method") if has_id else None

        raw_params = msg.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return (
                _jsonrpc_error(req_id, -32602, "Invalid params: expected object")
                if has_id
                else None
            )
        params = raw_params or {}

        # Notifications (no id) never emit a response
        if method == "notifications/initialized" or not has_id:
            return None

        if method == "initialize":
            return _jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "resources": {"subscribe": False, "listChanged": False},
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )

        if method == "ping":
            return _jsonrpc_ok(req_id, {})

        if method == "resources/list":
            return _jsonrpc_ok(req_id, {"resources": self.list_resources()})

        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'uri' is required")
            try:
                return _jsonrpc_ok(req_id, self.read_resource(uri))
            except KeyError as exc:
                return _jsonrpc_error(req_id, -32002, f"Resource not found: {exc}")
            except (ValueError, MemPalaceError) as exc:
                return _jsonrpc_error(req_id, -32602, str(exc))

        if method == "tools/list":
            return _jsonrpc_ok(req_id, {"tools": self.list_tools()})

        if method == "tools/call":
            if not isinstance(params.get("name"), str):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'name' is required")
            tool_name = params["name"]
            tool_args = params.get("arguments")
            if tool_args is not None and not isinstance(tool_args, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object")
            return _jsonrpc_ok(req_id, self.call_tool(tool_name, tool_args))

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def serve_stdio(
        self,
        stdin: Optional[TextIO] = None,
        stdout: Optional[TextIO] = None,
    ) -> None:
        """Serve newline-delimited JSON-RPC 2.0 requests over stdio."""
        if stdin is None and hasattr(sys.stdin, "reconfigure"):
            try:
                sys.stdin.reconfigure(encoding="utf-8")
            except Exception:
                pass
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout

        for line in in_stream:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError as exc:
                resp: Optional[Dict[str, Any]] = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            else:
                try:
                    resp = self.handle_message(msg)
                except Exception as exc:  # noqa: BLE001 - keep stdio server alive
                    if isinstance(msg, dict) and "id" in msg:
                        resp = _jsonrpc_error(msg.get("id"), -32603, f"Internal error: {exc}")
                    else:
                        resp = None
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_stream.flush()
