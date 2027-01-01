# Core Purpose: MemPalace — Hierarchical Multi-Agent Memory & Deterministic Event Replay

## 1. Mission
Provide a lightweight, zero-vector-database, filesystem-backed three-layer memory palace (`palace://`), cryptographic append-only event-sourced decision stack (`decision_events.jsonl`), tiered L0/L1/L2 context envelopes, and fail-closed process heartbeat supervision for multi-agent workflows.

## 2. Bounded Context & Invariants
- **Append-Only Cryptographic Integrity**: `decision_events.jsonl` is the single source of truth; historical rows must never be edited in place or break the SHA-256 hash chain / monotonic `seq_id`.
- **Zero Vector-DB / Filesystem Portability**: Core state stays plain, human-inspectable, git-friendly files with zero hardcoded absolute paths or external daemon dependencies.
- **Tiered Context Discipline**: Routine handoffs inject `L0` (~50 tokens) or `L1` (~300 tokens) envelopes — never dump raw `L2` payloads by default.
- **Fail-Closed Process Supervision**: Corrupt registries, non-finite JSON/floats (`NaN`/`Infinity`), and indeterminate OS PID liveness states fail closed rather than falsely reporting healthy.

## 3. Decision Trade-off Principles
Only repository-specific trade-offs that an agent cannot infer from general engineering defaults:
1. `[Event Integrity / Convenience]` When **fixing a bad historical decision entry** conflicts with **append-only SHA-256 chain continuity** → choose **append-only compensating event (`pop-decision` / superseding event)** (because rewriting history breaks deterministic replay and tamper detection) — **UNLESS** initializing a brand-new test fixture under `tmp_path`.
2. `[Context Budget / Completeness]` When **including full raw history in handoffs** conflicts with **L0/L1 tiered context budgets** → choose **L0/L1 summary envelopes with `palace://` pointers** (because dumping L2 balloons every downstream agent turn) — **UNLESS** auditing or time-travel replaying a specific sequence explicitly.
3. `[Supervision / Availability]` When **assuming an unreadable PID or corrupt registry is healthy** conflicts with **fail-closed liveness detection** → choose **fail-closed indeterminate/corrupt reporting** (because silent false-healthy hides stalled agents and leaks worktrees) — **UNLESS** an explicit OS-verified exit status proves termination.

## 4. Non-Regressable Guardrail Metrics
When promoted into `requirements-analyst` `frozen-acceptance`, emit each item below as an **untagged `Bk:` line** (never `[anti-requirement]` or `[non-goal]`), so `scripts/requirements_gate.py` enforces fail-closed non-`N/A` verification.

- **Offline Test Suite**: `pytest tests -q` exits `0`.
- **Hash-Chain Integrity Verification**: `mempalace verify-integrity` exits `0` with unbroken SHA-256 continuity.
