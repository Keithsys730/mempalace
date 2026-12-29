"""Zero-dependency SQLite FTS5 BM25 search index for MemPalace.

Indexes all 6 memory layers (rules, topology, active decision stack, dead ends,
history archive, and ALL audit events — not truncated to the last 100) using
Python's built-in `sqlite3` FTS5 virtual table with `unicode61` tokenization.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from .models import ContextLevel

if TYPE_CHECKING:
    from .core import MemoryPalace

_INDEX_FILENAME = ".fts_index.sqlite"
_CJK_CHAR_RE = re.compile(r"([\u4e00-\u9fff])")


def _segment_cjk(text: str) -> str:
    """Space-separate CJK Unified Ideographs so unicode61 enables phrase sub-matching."""
    return _CJK_CHAR_RE.sub(r" \1 ", text)


def _sanitize_fts_query(query: str) -> str:
    """Strip NUL bytes, segment CJK phrases, and quote every token for safe FTS5 MATCH."""
    cleaned = (query or "").replace("\x00", " ").strip()
    tokens = [tok for tok in cleaned.split() if tok]
    if not tokens:
        return ""
    quoted: list[str] = []
    for tok in tokens:
        segmented = " ".join(_segment_cjk(tok).split())
        if segmented:
            escaped = segmented.replace('"', '""')
            quoted.append(f'"{escaped}"')
    return " ".join(quoted)


def _compute_store_fingerprint(palace: MemoryPalace) -> str:
    """Compute a deterministic SHA-256 fingerprint of all indexed palace state."""
    rules_sig = sorted(
        (r.rule_id, r.category, r.description)
        for r in palace._immutable_rules.values()
    )
    topo_sig = sorted(
        (
            n.name,
            n.path,
            n.node_type,
            tuple(n.key_apis),
            n.verification_command or "",
        )
        for n in palace._topology.values()
    )
    events = palace.events
    summary = {
        "rules": rules_sig,
        "topology": topo_sig,
        "events_count": len(events),
        "latest_event_hash": events[-1].event_hash if events else "",
        "state": palace.state.model_dump(),
    }
    raw = json.dumps(summary, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class PalaceFTSIndex:
    """SQLite FTS5 BM25 search index persisted alongside a MemPalace store."""

    def __init__(self, store_dir: str) -> None:
        self.store_dir = store_dir
        os.makedirs(store_dir, exist_ok=True)
        self.db_path = os.path.join(store_dir, _INDEX_FILENAME)
        self._conn: Optional[sqlite3.Connection] = sqlite3.connect(
            self.db_path, timeout=15.0
        )
        try:
            self._conn.execute("PRAGMA busy_timeout=15000;")
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._ensure_schema()
        except Exception:
            self.close()
            raise

    def _ensure_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS palace_fts USING fts5(
                    uri UNINDEXED,
                    name,
                    node_type UNINDEXED,
                    match_field UNINDEXED,
                    body,
                    summary UNINDEXED,
                    tokenize='unicode61'
                )
                """
            )

    def __enter__(self) -> PalaceFTSIndex:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying SQLite connection cleanly."""
        if getattr(self, "_conn", None) is not None:
            self._conn.close()
            self._conn = None

    def _get_meta(self, key: str) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key = ?", (key,)
        ).fetchone()
        return row[0] if row else None

    def rebuild_if_stale(self, palace: MemoryPalace) -> bool:
        """Rebuild the FTS5 index iff the palace state fingerprint has changed."""
        fp = _compute_store_fingerprint(palace)
        if self._get_meta("fingerprint") == fp:
            return False

        rows: list[tuple[str, str, str, str, str, str]] = []

        # 1. Layer 1: Immutable Rules
        for r in palace._immutable_rules.values():
            body = f"{r.rule_id} {r.category} {r.description}"
            rows.append(
                (
                    f"palace://rules/{r.rule_id}",
                    r.rule_id,
                    "rule",
                    "rule",
                    body,
                    str(r.to_tiered(ContextLevel.L0)),
                )
            )

        # 2. Layer 2: Topology
        for n in palace._topology.values():
            apis_text = " ".join(n.key_apis)
            body = f"{n.name} {n.path} {n.node_type} {apis_text} {n.verification_command or ''}"
            rows.append(
                (
                    f"palace://topology/{n.name}",
                    n.name,
                    "topology",
                    "topology",
                    body,
                    str(n.to_tiered(ContextLevel.L0)),
                )
            )

        # 3. Layer 3: Active Decision Stack
        for idx, f in enumerate(palace.state.active_stack):
            extras = " ".join(
                list(f.assumptions)
                + list(f.dead_ends_explored)
                + list(f.pending_questions)
            )
            body = f"{f.frame_id} {f.topic} {f.verdict} {f.rationale} {extras}"
            rows.append(
                (
                    f"palace://decisions/stack/{idx}",
                    f.frame_id,
                    "decision_frame",
                    "active_stack",
                    body,
                    str(f.to_tiered(ContextLevel.L0)),
                )
            )

        # 4. Layer 3: Dead Ends Pool
        for idx, de in enumerate(palace.state.dead_ends_pool):
            path = str(de.get("path", ""))
            reason = str(de.get("reason", ""))
            topic = str(de.get("topic", ""))
            body = f"{path} {reason} {topic}"
            rows.append(
                (
                    f"palace://decisions/dead_ends/{idx}",
                    f"dead_end_{idx}",
                    "dead_end",
                    "dead_ends",
                    body,
                    f"[{path}] {reason}",
                )
            )

        # 5. Layer 3: History Archive
        for idx, f in enumerate(palace.state.history_archive):
            body = f"{f.frame_id} {f.topic} {f.verdict} {f.rationale}"
            rows.append(
                (
                    f"palace://decisions/history/{idx}",
                    f.frame_id,
                    "history_frame",
                    "history",
                    body,
                    str(f.to_tiered(ContextLevel.L0)),
                )
            )

        # 6. Audit Events (ALL events, not capped at last 100)
        for e in palace.events:
            ev_type = (
                e.event_type.value
                if hasattr(e.event_type, "value")
                else str(e.event_type)
            )
            payload_str = json.dumps(e.payload, ensure_ascii=False)
            body = f"{ev_type} {e.actor} {payload_str}"
            rows.append(
                (
                    f"palace://audit/events/{e.seq_id}",
                    f"evt_{e.seq_id:04d}",
                    "event",
                    "audit_event",
                    body,
                    str(e.to_tiered(ContextLevel.L0)),
                )
            )

        # Segment CJK runs in indexed body text so CJK sub-phrase queries match cleanly
        indexed_rows = [
            (uri, _segment_cjk(name), node_type, match_field, _segment_cjk(body), summary)
            for uri, name, node_type, match_field, body, summary in rows
        ]

        with self._conn:
            self._conn.execute("DELETE FROM palace_fts")
            if indexed_rows:
                self._conn.executemany(
                    """
                    INSERT INTO palace_fts (uri, name, node_type, match_field, body, summary)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    indexed_rows,
                )
            self._conn.execute(
                """
                INSERT INTO meta (key, value) VALUES ('fingerprint', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (fp,),
            )
        return True

    def search(
        self,
        palace: MemoryPalace,
        query: str,
        *,
        level: ContextLevel = ContextLevel.L1,
        limit: int = 20,
    ) -> List[Dict[str, Any]]:
        """Search all indexed memory layers with BM25 relevance ranking."""
        if not query or not query.strip() or limit <= 0:
            return []
        fts_query = _sanitize_fts_query(query)
        if not fts_query:
            return []

        self.rebuild_if_stale(palace)

        cursor = self._conn.execute(
            """
            SELECT uri, name, node_type, match_field, summary, bm25(palace_fts) AS rank
            FROM palace_fts
            WHERE palace_fts MATCH ?
            ORDER BY rank ASC
            LIMIT ?
            """,
            (fts_query, int(limit)),
        )
        results: List[Dict[str, Any]] = []
        for uri, name, node_type, match_field, summary, rank in cursor.fetchall():
            try:
                data = palace.resolve_uri(uri, level=level)
            except KeyError:
                data = {"summary": summary}
            results.append(
                {
                    "uri": uri,
                    "name": name,
                    "node_type": node_type,
                    "match_field": match_field,
                    "summary": summary,
                    "score": round(-float(rank), 4),
                    "data": data,
                }
            )
        return results
