"""Tests for automatic workspace topology scanning (sync_workspace_topology / sync-topology)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from mempalace.cli import main as cli_main
from mempalace.core import MemPalaceError, MemoryPalace


def _run_cli(argv: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> str:
    monkeypatch.setattr("sys.argv", ["mempalace", *argv])
    cli_main()
    return capsys.readouterr().out


def test_sync_workspace_topology_discovers_repos_and_manifests_with_portable_paths(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    # 1. Python Git repo with .venv + tests + pyproject scripts
    py_repo = ws / "alpha-scout"
    (py_repo / ".git").mkdir(parents=True)
    (py_repo / "tests").mkdir()
    (py_repo / ".venv" / "Scripts").mkdir(parents=True)
    (py_repo / ".venv" / "Scripts" / "python.exe").write_text("", encoding="utf-8")
    (py_repo / "pyproject.toml").write_text(
        '[project]\nname = "alpha-scout"\n[project.scripts]\nalpha-cli = "alpha:main"\nalpha-run = "alpha:run"\n',
        encoding="utf-8",
    )

    # 2. Node package (no .git) with scripts.test and bin dict
    node_pkg = ws / "beta-ui"
    node_pkg.mkdir()
    (node_pkg / "package.json").write_text(
        json.dumps({"name": "beta-ui", "scripts": {"test": "vitest"}, "bin": {"beta": "cli.js"}}),
        encoding="utf-8",
    )

    # 3. Rust repo with skills/
    rust_repo = ws / "gamma-core"
    rust_repo.mkdir()
    (rust_repo / ".git").write_text("gitdir: ../.git/worktrees/gamma\n", encoding="utf-8")
    (rust_repo / "Cargo.toml").write_text('[package]\nname = "gamma-core"\n', encoding="utf-8")
    (rust_repo / "SKILL.md").write_text("# gamma", encoding="utf-8")
    (rust_repo / "skills" / "sub-a").mkdir(parents=True)
    (rust_repo / "skills" / "sub-a" / "SKILL.md").write_text("# sub-a", encoding="utf-8")

    # 4. Go module
    go_repo = ws / "delta-gw"
    go_repo.mkdir()
    (go_repo / "go.mod").write_text("module example.com/delta\n", encoding="utf-8")

    # 5. Ignored directories (hidden, underscore, plain empty dir)
    (ws / ".claude" / ".git").mkdir(parents=True)
    (ws / "_archive" / ".git").mkdir(parents=True)
    (ws / "plain-notes").mkdir()

    # 6. Malformed pyproject.toml repo (must still register gracefully)
    broken_repo = ws / "broken-toml"
    (broken_repo / ".git").mkdir(parents=True)
    (broken_repo / "pyproject.toml").write_text("[project\ninvalid === toml", encoding="utf-8")

    store = tmp_path / "store"
    palace = MemoryPalace(store_dir=str(store))
    summary = palace.sync_workspace_topology(workspace_root=ws, now=1700000000.0)

    assert set(summary["added"]) == {"alpha-scout", "beta-ui", "gamma-core", "delta-gw", "broken-toml"}
    assert summary["updated"] == []
    assert summary["pruned"] == []
    assert summary["total"] == 5
    assert summary["verified_at"] == 1700000000.0

    topo = palace.topology
    assert topo["alpha-scout"].node_type == "repo"
    assert topo["alpha-scout"].verification_command == ".venv/Scripts/python -m pytest -q"
    assert "alpha-cli" in topo["alpha-scout"].key_apis
    assert "alpha-run" in topo["alpha-scout"].key_apis
    assert topo["alpha-scout"].last_verified_at == 1700000000.0

    assert topo["beta-ui"].node_type == "package"
    assert topo["beta-ui"].verification_command == "npm test"
    assert topo["beta-ui"].key_apis == ["beta"]

    assert topo["gamma-core"].node_type == "repo"
    assert topo["gamma-core"].verification_command == "cargo test"
    assert "skill" in topo["gamma-core"].key_apis
    assert "sub-a" in topo["gamma-core"].key_apis

    assert topo["delta-gw"].verification_command == "go test ./..."
    assert topo["broken-toml"].node_type == "repo"

    assert ".claude" not in topo
    assert "_archive" not in topo
    assert "plain-notes" not in topo

    raw_json = (store / "topology.json").read_text(encoding="utf-8")
    assert not re.search(r"[A-Za-z]:[/\\]", raw_json)


def test_sync_workspace_topology_prune_missing_and_escape_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("AI_WORKSPACE_DIR", str(ws))
    alive = ws / "alive-repo"
    (alive / ".git").mkdir(parents=True)

    # Create an outside directory that ../outside ACTUALLY resolves to
    outside = tmp_path / "outside"
    (outside / ".git").mkdir(parents=True)

    store = tmp_path / "store"
    store.mkdir(parents=True)
    # Write raw topology.json directly so register_topology_node/_load_topology cannot pre-rebase paths.
    (store / "topology.json").write_text(
        json.dumps(
            {
                "prompt-pin": {
                    "name": "prompt-pin",
                    "path": "prompt-pin",
                    "node_type": "repo",
                    "key_apis": ["proxy"],
                    "verification_command": "pytest",
                    "last_verified_at": None,
                },
                "escape-node": {
                    "name": "escape-node",
                    "path": "../outside",
                    "node_type": "repo",
                    "key_apis": [],
                    "verification_command": None,
                    "last_verified_at": None,
                },
                "empty-path": {
                    "name": "empty-path",
                    "path": "",
                    "node_type": "repo",
                    "key_apis": [],
                    "verification_command": None,
                    "last_verified_at": None,
                },
                "alive-repo": {
                    "name": "alive-repo",
                    "path": "alive-repo",
                    "node_type": "repo",
                    "key_apis": ["existing-api"],
                    "verification_command": "pytest",
                    "last_verified_at": None,
                },
            }
        ),
        encoding="utf-8",
    )

    palace = MemoryPalace(store_dir=str(store))

    # prune_missing=False preserves raw stale/escape/empty paths without writing drive letters into topology.json
    s_keep = palace.sync_workspace_topology(workspace_root=ws, prune_missing=False, now=1700000001.0)
    assert s_keep["pruned"] == []
    assert s_keep["updated"] == ["alive-repo"]
    assert "prompt-pin" in palace.topology
    assert "escape-node" in palace.topology
    assert "empty-path" in palace.topology
    assert palace.topology["alive-repo"].key_apis == ["existing-api"]
    assert palace.topology["alive-repo"].verification_command == "pytest"
    assert palace.topology["alive-repo"].last_verified_at == 1700000001.0

    disk_keep_text = (store / "topology.json").read_text(encoding="utf-8")
    assert not re.search(r"[A-Za-z]:[/\\]", disk_keep_text)
    disk_keep = json.loads(disk_keep_text)
    assert disk_keep["escape-node"]["path"] == "../outside"
    assert disk_keep["empty-path"]["path"] == ""

    # prune_missing=True removes missing, empty, and escaping nodes (even when target exists!)
    s_prune = palace.sync_workspace_topology(workspace_root=ws, prune_missing=True, now=1700000002.0)
    assert set(s_prune["pruned"]) == {"prompt-pin", "escape-node", "empty-path"}
    assert list(palace.topology.keys()) == ["alive-repo"]
    disk_json = (store / "topology.json").read_text(encoding="utf-8")
    assert not re.search(r"[A-Za-z]:[/\\]", disk_json)

    # Cross-workspace pruning must not rebase onto AI_WORKSPACE_DIR
    other_ws = tmp_path / "other_ws"
    other_ws.mkdir()
    (other_ws / "other-repo" / ".git").mkdir(parents=True)
    s_cross = palace.sync_workspace_topology(workspace_root=other_ws, prune_missing=True, now=1700000003.0)
    assert s_cross["added"] == ["other-repo"]
    assert s_cross["pruned"] == ["alive-repo"]
    assert list(palace.topology.keys()) == ["other-repo"]


def test_sync_workspace_topology_nested_manifests_case_folding_and_junction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("AI_WORKSPACE_DIR", str(ws))

    # Deeply nested TOML/JSON must not raise RecursionError
    nested = ws / "nested-repo"
    (nested / ".git").mkdir(parents=True)
    (nested / "pyproject.toml").write_text("a = " + "[" * 1500 + "]" * 1500, encoding="utf-8")
    (nested / "package.json").write_text("[" * 5000 + "]" * 5000, encoding="utf-8")

    # Case-folding dedup: directory 'MyRepo' vs stored 'myrepo'
    my_repo = ws / "MyRepo"
    (my_repo / ".git").mkdir(parents=True)

    # Self-loop junction pointing to ws itself (if running on Windows)
    import os as _os
    import sys as _sys
    junction_path = ws / "selfloop"
    if _sys.platform == "win32":
        import subprocess as _sp
        (ws / ".git").mkdir(exist_ok=True)
        _sp.run(["cmd", "/c", "mklink", "/J", str(junction_path), str(ws)], capture_output=True)

    try:
        store = tmp_path / "store"
        palace = MemoryPalace(store_dir=str(store))
        palace.register_topology_node("myrepo", "myrepo", "repo", ["old-api"], "pytest")

        summary = palace.sync_workspace_topology(workspace_root=ws, prune_missing=True, now=1700000010.0)
        assert "nested-repo" in summary["added"]
        assert "MyRepo" in summary["updated"]
        assert "selfloop" not in palace.topology
        assert list(sorted(palace.topology.keys())) == ["MyRepo", "nested-repo"]
    finally:
        if _sys.platform == "win32" and junction_path.exists():
            _os.rmdir(str(junction_path))


def test_sync_workspace_topology_validation_errors(tmp_path: Path) -> None:
    palace = MemoryPalace(store_dir=str(tmp_path / "store"))
    missing = tmp_path / "does-not-exist"
    with pytest.raises(MemPalaceError):
        palace.sync_workspace_topology(workspace_root=missing)
    with pytest.raises(MemPalaceError):
        palace.sync_workspace_topology(workspace_root="")  # type: ignore[arg-type]

    ws = tmp_path / "ws"
    ws.mkdir()
    for bad_now in (-1.0, float("nan"), float("inf"), True, 10**400):
        with pytest.raises(MemPalaceError):
            palace.sync_workspace_topology(workspace_root=ws, now=bad_now)  # type: ignore[arg-type]
        with pytest.raises(MemPalaceError):
            palace.register_topology_node("bad", "bad", "repo", [], None, last_verified_at=bad_now)  # type: ignore[arg-type]


def test_register_topology_node_last_verified_at_backward_compat(tmp_path: Path) -> None:
    palace = MemoryPalace(store_dir=str(tmp_path / "store"))
    n_default = palace.register_topology_node("a", "a", "repo", ["api"], "pytest")
    assert n_default.last_verified_at is None
    n_ts = palace.register_topology_node("b", "b", "repo", ["api"], "pytest", last_verified_at=1234.5)
    assert n_ts.last_verified_at == 1234.5


def test_cli_sync_topology_json_and_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    repo = ws / "sample-repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "pyproject.toml").write_text('[project]\nname = "sample-repo"\n', encoding="utf-8")

    store = tmp_path / "store"
    palace = MemoryPalace(store_dir=str(store))
    palace.register_topology_node("prompt-pin", "prompt-pin", "repo", ["proxy"], "pytest")

    out_json = _run_cli(
        ["--store", str(store), "sync-topology", "--workspace", str(ws), "--prune", "--json"],
        monkeypatch,
        capsys,
    )
    payload = json.loads(out_json)
    assert payload["added"] == ["sample-repo"]
    assert payload["pruned"] == ["prompt-pin"]
    assert payload["total"] == 1
    assert isinstance(payload["verified_at"], float)

    tree_out = _run_cli(["--store", str(store), "tree"], monkeypatch, capsys)
    assert "sample-repo" in tree_out
    assert "prompt-pin" not in tree_out
