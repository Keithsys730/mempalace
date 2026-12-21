"""Process Supervision & Heartbeat Watcher for background tasks."""

import ctypes
import errno
import json
import math
import os
import sys
import time
from contextlib import contextmanager
from typing import Any, Callable, Dict, List, Optional, Tuple

import filelock

from .core import LockTimeoutError, MemPalaceError, _atomic_write_json
from .models import ProcessHeartbeat, TaskStatus

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_ERROR_INVALID_PARAMETER = 87
_STILL_ACTIVE = 259
_EPOCH_DIFF_100NS = 116444736000000000


def _reject_non_finite(token: str) -> None:
    """Reject non-standard JSON float constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-finite JSON constant is not allowed in supervisor registry: {token}")


def get_process_create_time(pid: int) -> Tuple[str, Optional[float]]:
    """Inspect OS process liveness and creation timestamp without misclassifying indeterminate states as dead."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return ("dead", None)

    if sys.platform == "win32":
        if pid > 0xFFFFFFFF:
            return ("dead", None)

        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
            ctypes.POINTER(wintypes.FILETIME),
        ]
        kernel32.GetProcessTimes.restype = wintypes.BOOL

        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            last_err = ctypes.get_last_error()
            if last_err == _ERROR_INVALID_PARAMETER:
                return ("dead", None)
            return ("indeterminate", None)
        try:
            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return ("indeterminate", None)
            if exit_code.value != _STILL_ACTIVE:
                return ("dead", None)
            creation = wintypes.FILETIME()
            exit_t = wintypes.FILETIME()
            kernel_t = wintypes.FILETIME()
            user_t = wintypes.FILETIME()
            if not kernel32.GetProcessTimes(
                handle,
                ctypes.byref(creation),
                ctypes.byref(exit_t),
                ctypes.byref(kernel_t),
                ctypes.byref(user_t),
            ):
                return ("indeterminate", None)
            # Disambiguate STILL_ACTIVE (259) collision when an exited process handle remains open.
            if exit_t.dwHighDateTime != 0 or exit_t.dwLowDateTime != 0:
                return ("dead", None)
            ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
            create_time = (ticks - _EPOCH_DIFF_100NS) / 10_000_000.0
            return ("alive", create_time)
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return ("dead", None)
    except PermissionError:
        return ("indeterminate", None)
    except OSError as err:
        if err.errno == errno.ESRCH:
            return ("dead", None)
        return ("indeterminate", None)

    return _posix_create_time_after_kill(pid, sys.platform)


def _posix_create_time_after_kill(pid: int, platform: str) -> Tuple[str, Optional[float]]:
    """Read process start time from /proc on Linux after os.kill(pid, 0) succeeded."""
    if not platform.startswith("linux"):
        return ("indeterminate", None)

    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            stat_content = f.read()
        rparen = stat_content.rfind(")")
        if rparen == -1:
            return ("indeterminate", None)
        fields_after_comm = stat_content[rparen + 1 :].split()
        # Field 22 (starttime) is index 19 after comm (field 3 is index 0).
        if len(fields_after_comm) <= 19:
            return ("indeterminate", None)
        clk_tck = os.sysconf("SC_CLK_TCK")
        return ("alive", float(fields_after_comm[19]) / float(clk_tck))
    except FileNotFoundError:
        return ("dead", None)
    except (OSError, ValueError):
        return ("indeterminate", None)


def _is_finite_real(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def probe_process_liveness(
    pid: int,
    expected_create_time: float,
    tolerance_sec: float = 0.05,
) -> str:
    """Classify a tracked PID against its expected creation timestamp."""
    if not _is_finite_real(expected_create_time) or not _is_finite_real(tolerance_sec) or tolerance_sec < 0:
        return "indeterminate"
    status, actual_create_time = get_process_create_time(pid)
    if status == "dead":
        return "dead"
    if status != "alive" or not _is_finite_real(actual_create_time):
        return "indeterminate"
    if abs(actual_create_time - expected_create_time) > tolerance_sec:
        return "pid_reused"
    return "alive"


class ProcessSupervisor:
    """Supervises concurrent agent background tasks and detects stalled processes."""

    def __init__(
        self,
        store_dir: Optional[str] = None,
        default_timeout_sec: float = 120.0,
        liveness_probe: Optional[Callable[[int, float], str]] = None,
    ):
        self.store_dir = store_dir
        self.default_timeout_sec = default_timeout_sec
        self._liveness_probe: Callable[[int, float], str] = liveness_probe or probe_process_liveness
        self._last_eval_mutated: bool = False
        self.tasks: Dict[str, ProcessHeartbeat] = {}

        if self.store_dir:
            os.makedirs(self.store_dir, exist_ok=True)
            self.lock_file = os.path.join(self.store_dir, ".supervisor.lock")
            self._lock = filelock.FileLock(self.lock_file, timeout=10.0)
            self.registry_file = os.path.join(self.store_dir, "heartbeats.json")
            with self._acquire_lock():
                self._load_registry()
        else:
            self._lock = None
            self.registry_file = None

    @contextmanager
    def _acquire_lock(self):
        if not self._lock:
            yield
            return
        try:
            with self._lock:
                yield
        except filelock.Timeout as err:
            raise LockTimeoutError(f"Timeout waiting to acquire supervisor lock on {self.lock_file}: {err}") from err

    def _load_registry(self):
        if self.registry_file and os.path.exists(self.registry_file):
            try:
                with open(self.registry_file, "r", encoding="utf-8") as f:
                    data = json.load(f, parse_constant=_reject_non_finite)
                if not isinstance(data, dict):
                    raise ValueError(f"Expected JSON object in supervisor registry, got {type(data).__name__}")
                self.tasks = {k: ProcessHeartbeat(**v) for k, v in data.items()}
            except (json.JSONDecodeError, OSError, TypeError, ValueError) as err:
                raise MemPalaceError(
                    f"Fail-closed: failed to load supervisor registry '{self.registry_file}': {err}"
                ) from err

    def _save_registry(self):
        if self.registry_file and self._lock:
            _atomic_write_json(
                self.registry_file,
                {k: v.model_dump() for k, v in self.tasks.items()}
            )

    def register_task(
        self,
        task_id: str,
        role: str,
        timeout_sec: Optional[float] = None,
        pid: Optional[int] = None
    ) -> ProcessHeartbeat:
        timeout = timeout_sec or self.default_timeout_sec
        process_pid = pid if pid is not None else os.getpid()
        liveness_status, create_time = get_process_create_time(process_pid)
        process_create_time = create_time if liveness_status == "alive" else None

        if self._lock:
            with self._acquire_lock():
                self._load_registry()
                hb = ProcessHeartbeat(
                    task_id=task_id,
                    role=role,
                    status=TaskStatus.RUNNING,
                    last_heartbeat=time.time(),
                    timeout_seconds=timeout,
                    pid=process_pid,
                    process_create_time=process_create_time,
                )
                self.tasks[task_id] = hb
                self._save_registry()
                return hb.model_copy(deep=True)
        else:
            hb = ProcessHeartbeat(
                task_id=task_id,
                role=role,
                status=TaskStatus.RUNNING,
                last_heartbeat=time.time(),
                timeout_seconds=timeout,
                pid=process_pid,
                process_create_time=process_create_time,
            )
            self.tasks[task_id] = hb
            return hb

    def record_heartbeat(
        self,
        task_id: str,
        log_snippet: str = "",
        status: TaskStatus = TaskStatus.RUNNING,
        progress_epoch: Optional[int] = None,
        allow_stalled_revive: bool = True
    ):
        status_enum = TaskStatus(status) if isinstance(status, str) else status
        if self._lock:
            with self._acquire_lock():
                self._load_registry()
                if task_id in self.tasks:
                    hb = self.tasks[task_id]
                    current_status = hb.status if isinstance(hb.status, TaskStatus) else TaskStatus(hb.status)
                    if current_status in (TaskStatus.COMPLETED, TaskStatus.FAILED):
                        if status_enum == TaskStatus.RUNNING:
                            raise ValueError(
                                f"Cannot revive task '{task_id}' from terminal status '{current_status.value}' without explicit re-registration."
                            )
                    if current_status == TaskStatus.STALLED and status_enum == TaskStatus.RUNNING and not allow_stalled_revive:
                        raise ValueError(
                            f"Cannot revive stalled task '{task_id}' without explicit allow_stalled_revive gate."
                        )
                    hb.last_heartbeat = time.time()
                    if log_snippet:
                        hb.last_log_snippet = log_snippet[-300:]
                    hb.status = status_enum
                    if progress_epoch is not None:
                        if progress_epoch < hb.progress_epoch:
                            raise ValueError(f"Progress epoch regression: {progress_epoch} < {hb.progress_epoch}")
                        hb.progress_epoch = progress_epoch
                    self._save_registry()
        else:
            if task_id in self.tasks:
                hb = self.tasks[task_id]
                current_status = hb.status if isinstance(hb.status, TaskStatus) else TaskStatus(hb.status)
                if current_status in (TaskStatus.COMPLETED, TaskStatus.FAILED):
                    if status_enum == TaskStatus.RUNNING:
                        raise ValueError(
                            f"Cannot revive task '{task_id}' from terminal status '{current_status.value}' without explicit re-registration."
                        )
                if current_status == TaskStatus.STALLED and status_enum == TaskStatus.RUNNING and not allow_stalled_revive:
                    raise ValueError(
                        f"Cannot revive stalled task '{task_id}' without explicit allow_stalled_revive gate."
                    )
                hb.last_heartbeat = time.time()
                if log_snippet:
                    hb.last_log_snippet = log_snippet[-300:]
                hb.status = status_enum
                if progress_epoch is not None:
                    if progress_epoch < hb.progress_epoch:
                        raise ValueError(f"Progress epoch regression: {progress_epoch} < {hb.progress_epoch}")
                    hb.progress_epoch = progress_epoch

    def check_health(self) -> Dict[str, Any]:
        """Inspect all tasks and exhaustively classify status without unnecessary steady-state writes."""
        if self._lock:
            with self._acquire_lock():
                self._load_registry()
                res = self._evaluate_health()
                if self._last_eval_mutated:
                    self._save_registry()
                return res
        else:
            return self._evaluate_health()

    def _evaluate_health(self) -> Dict[str, Any]:
        now = time.time()
        mutated = False
        healthy = []
        stalled = []
        failed = []
        completed = []
        idle = []

        for hb in self.tasks.values():
            status = hb.status if isinstance(hb.status, TaskStatus) else TaskStatus(hb.status)
            elapsed = max(0.0, now - hb.last_heartbeat)

            if status in (TaskStatus.COMPLETED, "completed", "finished", "done"):
                completed.append({
                    "task_id": hb.task_id,
                    "role": hb.role,
                    "status": TaskStatus.COMPLETED.value,
                    "elapsed_sec": round(elapsed, 1),
                    "pid": hb.pid
                })
            elif status in (TaskStatus.FAILED, "failed", "error"):
                failed.append({
                    "task_id": hb.task_id,
                    "role": hb.role,
                    "status": TaskStatus.FAILED.value,
                    "elapsed_sec": round(elapsed, 1),
                    "last_log": hb.last_log_snippet,
                    "pid": hb.pid
                })
            elif status in (TaskStatus.IDLE, "idle"):
                idle.append({
                    "task_id": hb.task_id,
                    "role": hb.role,
                    "status": TaskStatus.IDLE.value,
                    "elapsed_sec": round(elapsed, 1),
                    "pid": hb.pid
                })
            elif status in (TaskStatus.STALLED, "stalled"):
                stalled.append({
                    "task_id": hb.task_id,
                    "role": hb.role,
                    "status": TaskStatus.STALLED.value,
                    "elapsed_sec": round(elapsed, 1),
                    "timeout_sec": hb.timeout_seconds,
                    "last_log": hb.last_log_snippet,
                    "pid": hb.pid
                })
            elif status in (TaskStatus.RUNNING, "running"):
                liveness_state: Optional[str] = None
                if hb.pid is not None and hb.process_create_time is not None:
                    liveness_state = self._liveness_probe(hb.pid, hb.process_create_time)
                if liveness_state in ("dead", "pid_reused"):
                    hb.status = TaskStatus.FAILED
                    mutated = True
                    failed.append({
                        "task_id": hb.task_id,
                        "role": hb.role,
                        "status": TaskStatus.FAILED.value,
                        "elapsed_sec": round(elapsed, 1),
                        "last_log": hb.last_log_snippet,
                        "pid": hb.pid,
                        "liveness_state": liveness_state,
                    })
                elif elapsed > hb.timeout_seconds:
                    hb.status = TaskStatus.STALLED
                    mutated = True
                    stalled.append({
                        "task_id": hb.task_id,
                        "role": hb.role,
                        "status": TaskStatus.STALLED.value,
                        "elapsed_sec": round(elapsed, 1),
                        "timeout_sec": hb.timeout_seconds,
                        "last_log": hb.last_log_snippet,
                        "pid": hb.pid
                    })
                else:
                    healthy.append({
                        "task_id": hb.task_id,
                        "role": hb.role,
                        "status": TaskStatus.RUNNING.value,
                        "elapsed_sec": round(elapsed, 1),
                        "pid": hb.pid
                    })
            else:
                hb.status = TaskStatus.FAILED
                mutated = True
                failed.append({
                    "task_id": hb.task_id,
                    "role": hb.role,
                    "status": TaskStatus.FAILED.value,
                    "elapsed_sec": round(elapsed, 1),
                    "last_log": hb.last_log_snippet,
                    "pid": hb.pid
                })

        self._last_eval_mutated = mutated
        return {
            "total_tasks": len(self.tasks),
            "healthy_count": len(healthy),
            "stalled_count": len(stalled),
            "failed_count": len(failed),
            "completed_count": len(completed),
            "idle_count": len(idle),
            "healthy_tasks": healthy,
            "stalled_tasks": stalled,
            "failed_tasks": failed,
            "completed_tasks": completed,
            "idle_tasks": idle
        }

