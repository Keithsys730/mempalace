"""Hardening regression tests for ProcessSupervisor fail-closed reads and PID identity liveness."""

import json
import os
import subprocess
import sys
import time
import pytest

from mempalace.core import MemPalaceError
from mempalace.models import TaskStatus
from mempalace.supervisor import (
    ProcessSupervisor,
    _posix_create_time_after_kill,
    get_process_create_time,
    probe_process_liveness,
)


@pytest.mark.parametrize(
    "payload",
    [
        "{corrupt",
        "[]",
        json.dumps({"bad-task": {"task_id": "bad-task"}}),
    ],
)
def test_load_registry_fail_closed_preserves_corrupt_file(tmp_path, payload):
    store_dir = str(tmp_path / "store")
    os.makedirs(store_dir, exist_ok=True)
    reg_file = os.path.join(store_dir, "heartbeats.json")
    raw_bytes = payload.encode("utf-8")
    with open(reg_file, "wb") as f:
        f.write(raw_bytes)

    with pytest.raises(MemPalaceError, match="Fail-closed"):
        ProcessSupervisor(store_dir=store_dir)

    with open(reg_file, "rb") as f:
        assert f.read() == raw_bytes


def test_check_health_after_external_corruption_does_not_wipe_file(tmp_path):
    store_dir = str(tmp_path / "store")
    sup = ProcessSupervisor(store_dir=store_dir, default_timeout_sec=60.0)
    sup.register_task("task-1", "worker", pid=99999999)

    corrupt_bytes = b"{external corruption"
    with open(sup.registry_file, "wb") as f:
        f.write(corrupt_bytes)

    with pytest.raises(MemPalaceError, match="Fail-closed"):
        sup.check_health()

    with open(sup.registry_file, "rb") as f:
        assert f.read() == corrupt_bytes


def test_check_health_steady_state_is_write_free(tmp_path):
    store_dir = str(tmp_path / "store")
    sup = ProcessSupervisor(store_dir=store_dir, default_timeout_sec=60.0)
    sup.register_task("steady-task", "worker", timeout_sec=60.0, pid=99999999)

    old_ts = time.time() - 300.0
    os.utime(sup.registry_file, (old_ts, old_ts))
    mtime_before = os.path.getmtime(sup.registry_file)

    health = sup.check_health()
    assert health["healthy_count"] == 1
    assert os.path.getmtime(sup.registry_file) == mtime_before

    # Now verify state transition (RUNNING -> STALLED) IS persisted.
    sup.register_task("expiring-task", "worker", timeout_sec=0.05, pid=99999999)
    time.sleep(0.1)
    h2 = sup.check_health()
    assert h2["stalled_count"] == 1

    fresh = ProcessSupervisor(store_dir=store_dir, default_timeout_sec=60.0)
    assert fresh.tasks["expiring-task"].status == TaskStatus.STALLED


def test_real_subprocess_crash_detected_before_timeout(tmp_path):
    store_dir = str(tmp_path / "store")
    sup = ProcessSupervisor(store_dir=store_dir, default_timeout_sec=120.0)
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        hb = sup.register_task("child-task", "worker", timeout_sec=120.0, pid=proc.pid)
        assert hb.process_create_time is not None

        h1 = sup.check_health()
        assert h1["healthy_count"] == 1
        assert h1["failed_count"] == 0

        proc.terminate()
        proc.wait(timeout=5.0)

        h2 = sup.check_health()
        assert h2["healthy_count"] == 0
        assert h2["failed_count"] == 1
        assert h2["failed_tasks"][0]["task_id"] == "child-task"
        assert h2["failed_tasks"][0]["liveness_state"] == "dead"

        # Persisted failure survives reload.
        reloaded = ProcessSupervisor(store_dir=store_dir)
        assert reloaded.tasks["child-task"].status == TaskStatus.FAILED
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)


def test_pid_reuse_detected_via_create_time_mismatch(tmp_path):
    store_dir = str(tmp_path / "store")
    sup = ProcessSupervisor(store_dir=store_dir, default_timeout_sec=120.0)
    hb = sup.register_task("reuse-task", "worker", timeout_sec=120.0, pid=os.getpid())
    assert hb.process_create_time is not None

    with open(sup.registry_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    data["reuse-task"]["process_create_time"] = hb.process_create_time - 3600.0
    with open(sup.registry_file, "w", encoding="utf-8") as f:
        json.dump(data, f)

    health = sup.check_health()
    assert health["healthy_count"] == 0
    assert health["failed_count"] == 1
    assert health["failed_tasks"][0]["task_id"] == "reuse-task"
    assert health["failed_tasks"][0]["liveness_state"] == "pid_reused"


def test_indeterminate_liveness_never_marked_dead(tmp_path):
    store_dir = str(tmp_path / "store")
    sup = ProcessSupervisor(
        store_dir=store_dir,
        default_timeout_sec=120.0,
        liveness_probe=lambda pid, ct: "indeterminate",
    )
    hb = sup.register_task("indet-task", "worker", timeout_sec=120.0, pid=os.getpid())
    assert hb.process_create_time is not None

    health = sup.check_health()
    assert health["healthy_count"] == 1
    assert health["failed_count"] == 0


def test_synthetic_pid_remains_backward_compatible(tmp_path):
    store_dir = str(tmp_path / "store")
    sup = ProcessSupervisor(store_dir=store_dir, default_timeout_sec=60.0)
    hb = sup.register_task("synthetic-task", "runner", timeout_sec=60.0, pid=99999999)
    assert hb.process_create_time is None

    health = sup.check_health()
    assert health["healthy_count"] == 1
    assert health["failed_count"] == 0


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DWORD PID truncation guard")
def test_windows_dword_pid_truncation_rejected():
    mypid = os.getpid()
    assert get_process_create_time((1 << 32) + mypid) == ("dead", None)
    assert get_process_create_time((1 << 32) + 4) == ("dead", None)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows STILL_ACTIVE (259) collision guard")
def test_windows_exit_code_259_while_handle_open_is_dead():
    proc = subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(259)"])
    try:
        proc.wait(timeout=5.0)
        assert proc.returncode == 259
        assert get_process_create_time(proc.pid) == ("dead", None)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)


@pytest.mark.parametrize("constant_literal", ["NaN", "Infinity", "-Infinity", "1e309", "-1e309"])
@pytest.mark.parametrize("field_name", ["process_create_time", "last_heartbeat", "timeout_seconds"])
def test_non_finite_json_constants_fail_closed(tmp_path, field_name, constant_literal):
    store_dir = str(tmp_path / "store")
    os.makedirs(store_dir, exist_ok=True)
    reg_file = os.path.join(store_dir, "heartbeats.json")
    raw_bytes = (
        f'{{"t": {{"task_id": "t", "role": "w", "pid": {os.getpid()}, '
        f'"{field_name}": {constant_literal}}}}}'
    ).encode("utf-8")
    with open(reg_file, "wb") as f:
        f.write(raw_bytes)

    with pytest.raises(MemPalaceError, match="Fail-closed"):
        ProcessSupervisor(store_dir=store_dir)

    with open(reg_file, "rb") as f:
        assert f.read() == raw_bytes


def test_probe_process_liveness_non_finite_inputs():
    assert probe_process_liveness(os.getpid(), float("nan")) == "indeterminate"
    assert probe_process_liveness(os.getpid(), float("inf")) == "indeterminate"
    assert probe_process_liveness(os.getpid(), float("-inf")) == "indeterminate"
    assert probe_process_liveness(os.getpid(), 10**400) == "indeterminate"
    assert probe_process_liveness(os.getpid(), 0.0, tolerance_sec=float("nan")) == "indeterminate"
    assert probe_process_liveness(os.getpid(), 0.0, tolerance_sec=float("inf")) == "indeterminate"
    assert probe_process_liveness(os.getpid(), 0.0, tolerance_sec=-1.0) == "indeterminate"


@pytest.mark.parametrize("platform", ["darwin", "freebsd14", "openbsd7"])
def test_non_linux_posix_returns_indeterminate_without_proc(platform):
    assert _posix_create_time_after_kill(os.getpid(), platform) == ("indeterminate", None)
