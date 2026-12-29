"""Offline unit and integration tests for MemPalace SQLite FTS5 index & MCP stdio server."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from mempalace import MemPalaceMCPServer, MemoryPalace, PalaceFTSIndex
from mempalace.models import ContextLevel


def _seed_palace(store_dir: Path) -> MemoryPalace:
    palace = MemoryPalace(store_dir=str(store_dir))
    palace.add_immutable_rule(
        "INV-001", "Governance", "Fail-closed on unprovable state checks."
    )
    palace.register_topology_node(
        "stockforge",
        "stockforge",
        "repo",
        ["hrp", "cvar", "sec_edgar"],
        "pytest -q",
    )
    palace.push_decision(
        topic="Adopt SQLite FTS5",
        verdict="BUILD",
        rationale="Zero-dependency BM25 search across all decision events",
        decided_by="architect",
    )
    palace.record_dead_end(
        path="heavy-vector-db",
        reason="Breaks zero-dependency offline constraint",
        actor="architect",
    )
    return palace


# ── SQLite FTS5 tests ──────────────────────────────────────────


def test_fts_indexes_all_six_layers_and_events_beyond_last_100(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    palace = _seed_palace(store_dir)
    # Emit an early needle event, then archive it and add >115 more events
    palace.push_decision(
        topic="Needle Alpha",
        verdict="BUILD",
        rationale="quantum_needle_token_98765 archived decision",
        decided_by="tester",
    )
    palace.pop_decision(reason="archive needle", actor="tester")
    for i in range(115):
        palace.record_dead_end(
            path=f"filler_{i}",
            reason=f"Routine noise entry {i}",
            actor="tester",
        )
    assert len(palace.events) > 115

    # Legacy substring `find` caps audit events at last 100, while FTS5 indexes ALL events
    results_event = palace.search_fts("quantum_needle_token_98765", limit=10)
    uris = [r["uri"] for r in results_event]
    assert any(u.startswith("palace://audit/events/") for u in uris)
    assert any(u.startswith("palace://decisions/history/") for u in uris)

    # All remaining layers indexed
    assert any(r["node_type"] == "rule" for r in palace.search_fts("INV-001"))
    assert any(r["node_type"] == "topology" for r in palace.search_fts("sec_edgar"))
    assert any(
        r["node_type"] == "decision_frame" for r in palace.search_fts("BM25")
    )
    assert any(
        r["node_type"] == "dead_end" for r in palace.search_fts("heavy-vector-db")
    )


def test_fts_bm25_ranking_and_fingerprint_rebuild(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    palace = _seed_palace(store_dir)
    palace.record_dead_end(
        path="exact_marker_doc",
        reason="exact_marker_doc exact_marker_doc repeated signal",
        actor="tester",
    )
    palace.record_dead_end(
        path="weak_doc",
        reason="brief mention of exact_marker_doc among many unrelated words alpha beta gamma delta epsilon zeta eta theta",
        actor="tester",
    )

    with PalaceFTSIndex(str(store_dir)) as idx:
        assert idx.rebuild_if_stale(palace) is True
        assert idx.rebuild_if_stale(palace) is False

        results = idx.search(palace, "exact_marker_doc", level=ContextLevel.L0)
        assert len(results) >= 2
        # Higher positive BM25 score (more relevant) must appear first
        assert results[0]["score"] >= results[1]["score"]
        assert "exact_marker_doc" in results[0]["summary"]

        palace.push_decision(
            topic="Fresh Event",
            verdict="BUILD",
            rationale="triggers index refresh",
            decided_by="tester",
        )
        assert idx.rebuild_if_stale(palace) is True
        assert idx.rebuild_if_stale(palace) is False


@pytest.mark.parametrize(
    "weird_query",
    [
        "palace://rules/INV-001",
        "C++",
        "a-b:c",
        '"unclosed',
        "",
        "   ",
        "OR AND NOT ()",
    ],
)
def test_fts_query_sanitization_never_raises(tmp_path: Path, weird_query: str) -> None:
    store_dir = tmp_path / "store"
    palace = _seed_palace(store_dir)
    res = palace.search_fts(weird_query)
    assert isinstance(res, list)


def test_cli_find_fts_json(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    _seed_palace(store_dir)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mempalace.cli",
            "--store",
            str(store_dir),
            "find",
            "BM25",
            "--fts",
            "--limit",
            "5",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    data = json.loads(proc.stdout)
    assert isinstance(data, list)
    assert len(data) >= 1
    assert "score" in data[0]
    assert data[0]["uri"].startswith("palace://")


# ── MCP JSON-RPC 2.0 Server tests ──────────────────────────────


def test_mcp_handshake_and_resources(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    _seed_palace(store_dir)
    server = MemPalaceMCPServer(store_dir=str(store_dir))

    init_resp = server.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    )
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "mempalace"
    assert init_resp["result"]["protocolVersion"] == "2024-11-05"

    assert (
        server.handle_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        is None
    )
    ping_resp = server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping_resp == {"jsonrpc": "2.0", "id": 2, "result": {}}

    res_list = server.handle_message(
        {"jsonrpc": "2.0", "id": 3, "method": "resources/list"}
    )
    assert res_list is not None
    uris = {r["uri"] for r in res_list["result"]["resources"]}
    assert "palace://context/L0" in uris
    assert "palace://rules/INV-001" in uris
    assert "palace://topology/stockforge" in uris

    read_ctx = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "resources/read",
            "params": {"uri": "palace://context/L0"},
        }
    )
    assert read_ctx is not None
    parsed_ctx = json.loads(read_ctx["result"]["contents"][0]["text"])
    assert isinstance(parsed_ctx, (dict, str))

    read_rule = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": {"uri": "palace://rules/INV-001"},
        }
    )
    assert read_rule is not None
    assert "INV-001" in read_rule["result"]["contents"][0]["text"]

    bad_uri = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "resources/read",
            "params": {"uri": "palace://rules/NO-SUCH-RULE"},
        }
    )
    assert bad_uri is not None
    assert bad_uri["error"]["code"] == -32002


def test_mcp_tools_list_and_end_to_end_calls(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    _seed_palace(store_dir)
    server = MemPalaceMCPServer(store_dir=str(store_dir))

    tools_resp = server.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    )
    assert tools_resp is not None
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    expected_tools = {
        "palace_context",
        "palace_search",
        "palace_ls",
        "palace_view",
        "palace_push_decision",
        "palace_pop_decision",
        "palace_record_dead_end",
        "palace_verify_integrity",
    }
    assert tool_names == expected_tools
    for t in tools_resp["result"]["tools"]:
        assert t["inputSchema"]["type"] == "object"

    # Push -> Search (FTS & substring) -> Verify -> Dead end -> Pop
    push = server.call_tool(
        "palace_push_decision",
        {
            "topic": "MCP Integration",
            "verdict": "BUILD",
            "rationale": "unique_mcp_token_4242 enabled native tools",
        },
    )
    assert push["isError"] is False

    search_fts = server.call_tool(
        "palace_search", {"query": "unique_mcp_token_4242", "mode": "fts"}
    )
    assert search_fts["isError"] is False
    fts_items = json.loads(search_fts["content"][0]["text"])
    assert len(fts_items) >= 1

    search_sub = server.call_tool(
        "palace_search", {"query": "unique_mcp_token_4242", "mode": "substring"}
    )
    assert search_sub["isError"] is False
    assert len(json.loads(search_sub["content"][0]["text"])) >= 1

    verify = server.call_tool("palace_verify_integrity")
    assert verify["isError"] is False
    verify_data = json.loads(verify["content"][0]["text"])
    assert verify_data["ok"] is True

    de = server.call_tool(
        "palace_record_dead_end", {"path": "bad-idea", "reason": "too slow"}
    )
    assert de["isError"] is False

    popped = server.call_tool("palace_pop_decision", {"reason": "done"})
    assert popped["isError"] is False
    assert json.loads(popped["content"][0]["text"])["topic"] == "MCP Integration"

    unknown_tool = server.call_tool("does_not_exist", {})
    assert unknown_tool["isError"] is True


def test_mcp_serve_stdio_roundtrip_and_errors(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    _seed_palace(store_dir)
    server = MemPalaceMCPServer(store_dir=str(store_dir))

    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        "",
        "{invalid json",
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "unknown/method"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
    ]
    stdin_buf = io.StringIO("\n".join(lines) + "\n")
    stdout_buf = io.StringIO()

    server.serve_stdio(stdin=stdin_buf, stdout=stdout_buf)

    out_lines = [ln for ln in stdout_buf.getvalue().splitlines() if ln.strip()]
    # Notification and blank line emit no output -> exactly 4 JSON-RPC responses
    assert len(out_lines) == 4
    decoded = [json.loads(ln) for ln in out_lines]
    assert decoded[0]["id"] == 1 and "result" in decoded[0]
    assert decoded[1]["error"]["code"] == -32700
    assert decoded[2]["error"]["code"] == -32601
    assert decoded[3] == {"jsonrpc": "2.0", "id": 3, "result": {}}


def test_mcp_reloads_external_writes_and_keeps_fts_fresh(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    _seed_palace(store_dir)
    server = MemPalaceMCPServer(store_dir=str(store_dir))

    # External process writes a valid new decision while server is alive
    ext = MemoryPalace(store_dir=str(store_dir))
    ext.push_decision(
        topic="External Update",
        verdict="BUILD",
        rationale="external_sync_token_88888 採用資料庫索引方案",
        decided_by="cli",
    )

    verify = server.call_tool("palace_verify_integrity")
    assert verify["isError"] is False
    assert json.loads(verify["content"][0]["text"])["ok"] is True

    # CJK sub-phrase search must find the newly written external event
    cjk = server.call_tool("palace_search", {"query": "資料庫", "mode": "fts"})
    assert cjk["isError"] is False
    items = json.loads(cjk["content"][0]["text"])
    assert any("資料庫" in str(it["summary"]) or "External Update" in str(it["summary"]) for it in items)


def test_mcp_null_byte_query_and_strict_arg_validation(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    _seed_palace(store_dir)
    server = MemPalaceMCPServer(store_dir=str(store_dir))

    # Null byte query must not crash serve_stdio
    lines = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "palace_search", "arguments": {"query": "a\x00b"}},
            }
        ),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
    ]
    out_buf = io.StringIO()
    server.serve_stdio(stdin=io.StringIO("\n".join(lines) + "\n"), stdout=out_buf)
    decoded = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
    assert len(decoded) == 2
    assert decoded[0]["id"] == 1 and "result" in decoded[0]
    assert decoded[1] == {"jsonrpc": "2.0", "id": 2, "result": {}}

    # None topic rejected without polluting event log
    before_count = len(server.palace.events)
    bad_push = server.call_tool(
        "palace_push_decision",
        {"topic": None, "verdict": "BUILD", "rationale": "x"},
    )
    assert bad_push["isError"] is True
    assert len(server.palace.events) == before_count

    # Negative limit rejected in substring mode
    bad_limit = server.call_tool(
        "palace_search",
        {"query": "INV", "mode": "substring", "limit": -1},
    )
    assert bad_limit["isError"] is True
