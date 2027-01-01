"""C: drive file watcher, 3s stability debounce, tiered Info/Critical alerting, Windows toast notifications, growth alerts, reconciliation, and snapshots."""

from __future__ import annotations

from collections import deque
import fnmatch
import gc
import logging
import os
from pathlib import Path
import stat
import threading
import time
from typing import Any, Callable, Sequence
import uuid

import psutil
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from database import APP_DIR, MonitorDatabase, utc_now_iso

logger = logging.getLogger("win11_monitor.storage")

MB = 1024 * 1024
MAX_SEEN_FILES = 25000
REVIEW_EXTENSIONS = {".tmp", ".log", ".dmp", ".msi", ".exe"}
FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def normalize_path(p: str | Path) -> str:
    """Return canonical lowercase Windows path for consistent matching."""
    return os.path.normcase(os.path.abspath(str(p)))


def is_reparse_point(entry: os.DirEntry[str]) -> bool:
    """Return True if DirEntry is a symlink or NTFS junction/reparse point."""
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def get_file_tag(path: str) -> str | None:
    """Tag potentially cleanable extensions without ever deleting anything."""
    ext = os.path.splitext(path)[1].lower()
    if ext in REVIEW_EXTENSIONS:
        return "Review / Safe to Clean"
    return None


def _fmt_size_short(size_bytes: int) -> str:
    if size_bytes >= 1024 ** 3:
        return f"{size_bytes / (1024 ** 3):.2f} GB"
    return f"{size_bytes / MB:.1f} MB"


def find_writing_process(target_path: str) -> str | None:
    """Best-effort lookup of the process currently holding an open handle to target_path."""
    norm_target = normalize_path(target_path)
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                files = proc.open_files()
                for f in files:
                    if normalize_path(f.path) == norm_target:
                        return proc.info.get("name") or f"pid:{proc.info['pid']}"
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
    except Exception:
        return None
    return None


def send_windows_toast(title: str, body: str) -> bool:
    """Send a native Windows 11 toast notification via windows-toasts (graceful on error)."""
    try:
        from windows_toasts import InteractableWindowsToaster, Toast

        toaster = InteractableWindowsToaster("Win11 Monitor")
        toast = Toast(text_fields=[title, body])
        toaster.show_toast(toast)
        return True
    except Exception as exc:
        logger.warning("Windows toast notification skipped/failed: %s", exc)
        return False


class _WatchdogHandler(FileSystemEventHandler):
    def __init__(self, monitor: "StorageMonitor") -> None:
        super().__init__()
        self._monitor = monitor

    def on_created(self, event: FileSystemEvent) -> None:
        try:
            if not event.is_directory:
                self._monitor.enqueue_raw_event(str(event.src_path), "created")
        except Exception:
            logger.exception("Error in on_created")

    def on_modified(self, event: FileSystemEvent) -> None:
        try:
            if not event.is_directory:
                self._monitor.enqueue_raw_event(str(event.src_path), "modified")
        except Exception:
            logger.exception("Error in on_modified")

    def on_moved(self, event: FileSystemEvent) -> None:
        try:
            dest = getattr(event, "dest_path", None)
            if not event.is_directory and dest:
                self._monitor.enqueue_raw_event(str(dest), "created")
        except Exception:
            logger.exception("Error in on_moved")


class StorageMonitor:
    """Monitors watch_roots recursively with 3s debounce, Info/Critical alerting, growth alerts, reconciliation, and snapshots."""

    def __init__(
        self,
        db: MonitorDatabase,
        watch_roots: Sequence[str | Path] | None = None,
        debounce_seconds: float = 3.0,
        snapshot_drive: str = r"C:\\",
        enable_initial_snapshot: bool = True,
        toast_sender: Callable[[str, str], bool] | None = None,
        process_finder: Callable[[str], str | None] | None = None,
    ) -> None:
        self.db = db
        self.watch_roots = [os.path.abspath(str(r)) for r in (watch_roots or [r"C:\\"])]
        self.debounce_seconds = debounce_seconds
        self.snapshot_drive = os.path.abspath(snapshot_drive)
        self.enable_initial_snapshot = enable_initial_snapshot
        self._toast_sender = toast_sender or send_windows_toast
        self._process_finder = process_finder or find_writing_process

        self._start_time = time.time()
        self._stop_event = threading.Event()
        self._snapshot_trigger = threading.Event()
        self._reconcile_trigger = threading.Event()

        self._protected_prefixes = {normalize_path(APP_DIR)}
        self._protected_files = {normalize_path(p) for p in self.db.get_excluded_db_paths()}

        self._pending_lock = threading.Lock()
        self._pending: dict[str, dict[str, Any]] = {}

        self._seen_lock = threading.Lock()
        self._seen_files: dict[str, tuple[int, int]] = {}

        self._growth_lock = threading.Lock()
        self._folder_growth: dict[str, deque[tuple[float, int]]] = {}
        self._last_folder_alert: dict[str, float] = {}

        self._critical_lock = threading.Lock()
        self._critical_cooldowns: dict[str, float] = {}

        self._rate_lock = threading.Lock()
        self._rate_timestamps: deque[float] = deque()
        self.rate_limited_count = 0

        self._observers: list[Observer] = []
        self._debounce_thread: threading.Thread | None = None
        self._scheduler_thread: threading.Thread | None = None
        self._snapshot_lock = threading.Lock()
        self._snapshot_state_lock = threading.Lock()
        self._snapshot_running = False
        self._last_snapshot_at: str | None = None
        self._last_snapshot_folder_count: int = 0
        self._last_snapshot_error: str | None = None
        self.last_snapshot_duration_sec: float | None = None
        self.watcher_alive = False

    def get_snapshot_status(self) -> dict[str, Any]:
        with self._snapshot_state_lock:
            return {
                "running": self._snapshot_running,
                "last_run_at": self._last_snapshot_at,
                "last_duration_sec": self.last_snapshot_duration_sec,
                "last_folder_count": self._last_snapshot_folder_count,
                "last_error": self._last_snapshot_error,
            }

    def start(self) -> None:
        self._stop_event.clear()
        self._start_observers()

        self._debounce_thread = threading.Thread(
            target=self._debounce_loop,
            name="storage-debounce",
            daemon=True,
        )
        self._debounce_thread.start()

        self._scheduler_thread = threading.Thread(
            target=self._scheduler_loop,
            name="storage-scheduler",
            daemon=True,
        )
        self._scheduler_thread.start()

        self.record_disk_usage()
        if self.enable_initial_snapshot:
            self.trigger_snapshot(force=False)
        for root in self.watch_roots:
            logger.info("Watching root recursively: %s", root)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        self._snapshot_trigger.set()
        self._reconcile_trigger.set()
        for obs in self._observers:
            try:
                obs.stop()
                obs.join(timeout=timeout)
            except Exception:
                logger.exception("Error stopping watchdog observer")
        self._observers.clear()
        self.watcher_alive = False

        if self._debounce_thread is not None:
            self._debounce_thread.join(timeout=timeout)
        if self._scheduler_thread is not None:
            self._scheduler_thread.join(timeout=timeout)
        logger.info("StorageMonitor stopped")

    def _start_observers(self) -> None:
        self._observers.clear()
        alive_any = False
        for root in self.watch_roots:
            if not os.path.exists(root):
                logger.warning("Watch root does not exist: %s", root)
                continue
            try:
                obs = Observer()
                obs.schedule(_WatchdogHandler(self), root, recursive=True)
                obs.start()
                self._observers.append(obs)
                alive_any = True
            except Exception:
                logger.exception("Failed to start watchdog observer on %s", root)
        self.watcher_alive = alive_any

    # ------------------------------------------------------------------
    # Exclusions & Filters & Alert Tiers
    # ------------------------------------------------------------------

    def is_excluded(self, path: str) -> bool:
        norm = normalize_path(path)
        if norm in self._protected_files:
            return True
        for prefix in self._protected_prefixes:
            if norm == prefix or norm.startswith(prefix + os.sep):
                return True

        exclusions = self.db.get_settings().get("exclusions", [])
        for raw_pat in exclusions:
            if not raw_pat:
                continue
            pat = os.path.normcase(str(raw_pat).strip().rstrip("\\/"))
            if not pat:
                continue
            if "*" in pat or "?" in pat:
                if fnmatch.fnmatchcase(norm, pat) or fnmatch.fnmatchcase(norm, pat + os.sep + "*"):
                    return True
                cur = norm
                while True:
                    parent = os.path.dirname(cur)
                    if parent == cur:
                        break
                    if fnmatch.fnmatchcase(parent, pat):
                        return True
                    cur = parent
            else:
                if norm == pat or norm.startswith(pat + os.sep):
                    return True
        return False

    def _critical_threshold_bytes(self) -> int:
        settings = self.db.get_settings()
        mb = float(settings.get("critical_threshold_mb", 100.0))
        return max(1, int(mb * MB))

    def _critical_cooldown_seconds(self) -> float:
        settings = self.db.get_settings()
        return max(5.0, float(settings.get("critical_alert_cooldown_sec", 300)))

    def matches_size_filter(self, size_bytes: int) -> bool:
        if size_bytes <= 0:
            return False
        settings = self.db.get_settings()
        mode = settings.get("threshold_mode", "gte")
        mb = size_bytes / float(MB)

        if mode == "lt":
            threshold = float(settings.get("info_threshold_mb", settings.get("threshold_mb", 10.0)))
            return mb < threshold
        if mode == "range":
            min_mb = float(settings.get("range_min_mb", 1.0))
            max_mb = float(settings.get("range_max_mb", 50.0))
            return min_mb <= mb <= max_mb
        threshold = float(settings.get("info_threshold_mb", settings.get("threshold_mb", 10.0)))
        return mb >= threshold

    def _record_seen_file_locked(self, norm: str, sig: tuple[int, int]) -> None:
        self._seen_files[norm] = sig
        if len(self._seen_files) > MAX_SEEN_FILES:
            # Evict oldest 20% entries to bound memory
            drop_n = MAX_SEEN_FILES // 5
            for old_key in list(self._seen_files.keys())[:drop_n]:
                self._seen_files.pop(old_key, None)

    def _prune_memory_caches(self) -> None:
        now_epoch = time.time()
        settings = self.db.get_settings()
        win_sec = max(10, int(settings.get("folder_growth_window_sec", 300)))
        cutoff = now_epoch - win_sec
        with self._growth_lock:
            stale_folders = []
            for k, dq in self._folder_growth.items():
                while dq and dq[0][0] < cutoff:
                    dq.popleft()
                if not dq:
                    stale_folders.append(k)
            for k in stale_folders:
                self._folder_growth.pop(k, None)
            for k in [k for k, ts in self._last_folder_alert.items() if ts < cutoff]:
                self._last_folder_alert.pop(k, None)

        crit_cutoff = now_epoch - self._critical_cooldown_seconds()
        with self._critical_lock:
            for k in [k for k, ts in self._critical_cooldowns.items() if ts < crit_cutoff]:
                self._critical_cooldowns.pop(k, None)

    def _allow_critical_cooldown(self, norm_path: str, now_epoch: float) -> bool:
        cooldown = self._critical_cooldown_seconds()
        with self._critical_lock:
            last = self._critical_cooldowns.get(norm_path, 0.0)
            if (now_epoch - last) < cooldown:
                return False
            self._critical_cooldowns[norm_path] = now_epoch
            return True

    def _allow_rate_limit(self, now: float) -> bool:
        limit = int(self.db.get_settings().get("rate_limit_per_min", 120))
        if limit <= 0:
            return True
        with self._rate_lock:
            cutoff = now - 60.0
            while self._rate_timestamps and self._rate_timestamps[0] < cutoff:
                self._rate_timestamps.popleft()
            if len(self._rate_timestamps) >= limit:
                self.rate_limited_count += 1
                return False
            self._rate_timestamps.append(now)
            return True

    def _current_free_bytes(self) -> int:
        try:
            return int(psutil.disk_usage(self.snapshot_drive).free)
        except OSError:
            return 0

    def _dispatch_toast_async(self, path: str, size_bytes: int, free_bytes: int, proc_name: str | None) -> None:
        fname = os.path.basename(path) or path
        proc_part = f" · Process: {proc_name}" if proc_name else ""
        title = f"Critical Storage Alert: {fname} ({_fmt_size_short(size_bytes)})"
        body = f"Path: {path}\nC: Free: {_fmt_size_short(free_bytes)}{proc_part}"
        threading.Thread(
            target=self._toast_sender,
            args=(title, body),
            name="toast-notify",
            daemon=True,
        ).start()

    # ------------------------------------------------------------------
    # 3-Second Stability Debounce + Live Critical Threshold Detection
    # ------------------------------------------------------------------

    def enqueue_raw_event(self, raw_path: str, event_type: str) -> None:
        if not raw_path or self.is_excluded(raw_path):
            return
        norm = normalize_path(raw_path)
        now = time.monotonic()

        with self._pending_lock:
            existing = self._pending.get(norm)
            if existing is None:
                self._pending[norm] = {
                    "raw_path": os.path.abspath(raw_path),
                    "event_type": event_type,
                    "last_size": None,
                    "stable_since": None,
                    "last_event_ts": now,
                    "first_seen_ts": now,
                    "critical_alert_id": None,
                    "critical_event_id": None,
                    "critical_proc": None,
                }
            else:
                if existing["event_type"] != "created" and event_type == "created":
                    existing["event_type"] = "created"
                existing["raw_path"] = os.path.abspath(raw_path)
                existing["last_event_ts"] = now
                if existing["last_size"] is not None:
                    existing["stable_since"] = now

    def _trigger_provisional_critical(self, norm: str, raw_path: str, cur_size: int, event_type: str) -> None:
        now_epoch = time.time()
        if not self._allow_critical_cooldown(norm, now_epoch):
            return
        now_iso = utc_now_iso()
        free_bytes = self._current_free_bytes()
        proc_name = self._process_finder(raw_path)
        parent_folder = os.path.dirname(raw_path)
        tag = get_file_tag(raw_path)
        msg = f"File crossed Critical threshold while writing ({_fmt_size_short(cur_size)})"

        ev_id = self.db.record_file_event(
            path=raw_path,
            parent_folder=parent_folder,
            size_bytes=cur_size,
            event_type=event_type,
            tag=tag,
            timestamp=now_iso,
            severity="critical",
            process_name=proc_name,
            wait=True,
        )
        alert_id = self.db.record_critical_alert(
            path=raw_path,
            size_bytes=cur_size,
            free_bytes=free_bytes,
            process_name=proc_name,
            message=msg,
            settled=False,
            timestamp=now_iso,
        )
        with self._pending_lock:
            info = self._pending.get(norm)
            if info is not None:
                info["critical_alert_id"] = alert_id
                info["critical_event_id"] = ev_id
                info["critical_proc"] = proc_name

        self._dispatch_toast_async(raw_path, cur_size, free_bytes, proc_name)

    def _debounce_loop(self) -> None:
        while not self._stop_event.wait(0.25):
            now = time.monotonic()
            crit_bytes = self._critical_threshold_bytes()
            ready: list[tuple[str, str, int, str, int, int | None, int | None, str | None]] = []

            with self._pending_lock:
                keys = list(self._pending.keys())

            for norm in keys:
                with self._pending_lock:
                    info = self._pending.get(norm)
                    if info is None:
                        continue
                    raw_path = info["raw_path"]

                if self.is_excluded(raw_path):
                    with self._pending_lock:
                        self._pending.pop(norm, None)
                    continue

                try:
                    st = os.stat(raw_path, follow_symlinks=False)
                except FileNotFoundError:
                    with self._pending_lock:
                        dropped = self._pending.pop(norm, None)
                    if dropped and dropped.get("critical_alert_id"):
                        try:
                            self.db.update_critical_alert_settled(
                                alert_id=int(dropped["critical_alert_id"]),
                                size_bytes=int(dropped.get("last_size") or 0),
                                free_bytes=self._current_free_bytes(),
                                process_name=dropped.get("critical_proc"),
                                message="File was deleted or moved before settling",
                                timestamp=utc_now_iso(),
                            )
                        except Exception:
                            logger.debug("Failed updating disappeared critical alert for %s", raw_path)
                    continue
                except (PermissionError, OSError):
                    with self._pending_lock:
                        info = self._pending.get(norm)
                        if info and (now - info["first_seen_ts"]) > 120.0:
                            self._pending.pop(norm, None)
                    continue

                if stat.S_ISDIR(st.st_mode):
                    with self._pending_lock:
                        self._pending.pop(norm, None)
                    continue

                cur_size = st.st_size

                # Immediate mid-write Critical check while file is still growing/waiting debounce
                need_provisional = False
                ev_type_for_crit = "modified"
                with self._pending_lock:
                    info = self._pending.get(norm)
                    if info is not None and cur_size >= crit_bytes and info.get("critical_alert_id") is None:
                        need_provisional = True
                        ev_type_for_crit = info["event_type"]
                        # Mark in-flight to prevent duplicate dispatch
                        info["critical_alert_id"] = -1

                if need_provisional:
                    self._trigger_provisional_critical(norm, raw_path, cur_size, ev_type_for_crit)

                with self._pending_lock:
                    info = self._pending.get(norm)
                    if info is None:
                        continue

                    if info["last_size"] is None or cur_size != info["last_size"]:
                        info["last_size"] = cur_size
                        info["stable_since"] = now
                        continue

                    if info["stable_since"] is None:
                        info["stable_since"] = now
                        continue

                    if (
                        (now - info["stable_since"]) >= self.debounce_seconds
                        and (now - info["last_event_ts"]) >= self.debounce_seconds
                    ):
                        try:
                            st_final = os.stat(raw_path, follow_symlinks=False)
                        except (FileNotFoundError, PermissionError, OSError):
                            dropped = self._pending.pop(norm, None)
                            if dropped and dropped.get("critical_alert_id") and dropped["critical_alert_id"] > 0:
                                try:
                                    self.db.update_critical_alert_settled(
                                        alert_id=int(dropped["critical_alert_id"]),
                                        size_bytes=cur_size,
                                        free_bytes=self._current_free_bytes(),
                                        process_name=dropped.get("critical_proc"),
                                        message="File disappeared before final stat",
                                        timestamp=utc_now_iso(),
                                    )
                                except Exception:
                                    pass
                            continue

                        if st_final.st_size != cur_size:
                            info["last_size"] = st_final.st_size
                            info["stable_since"] = now
                            continue

                        event_type = info["event_type"]
                        crit_alert_id = info.get("critical_alert_id")
                        crit_event_id = info.get("critical_event_id")
                        crit_proc = info.get("critical_proc")
                        self._pending.pop(norm, None)
                        if st_final.st_size > 0:
                            with self._seen_lock:
                                prev = self._seen_files.get(norm)
                                prev_size = prev[0] if prev else 0
                                self._record_seen_file_locked(norm, (st_final.st_size, st_final.st_mtime_ns))
                            ready.append(
                                (
                                    norm,
                                    raw_path,
                                    st_final.st_size,
                                    event_type,
                                    prev_size,
                                    crit_alert_id if (crit_alert_id and crit_alert_id > 0) else None,
                                    crit_event_id,
                                    crit_proc,
                                )
                            )

            for item in ready:
                self._handle_finalized_file(*item)

    def _handle_finalized_file(
        self,
        norm: str,
        raw_path: str,
        final_size: int,
        event_type: str,
        prev_size: int = 0,
        crit_alert_id: int | None = None,
        crit_event_id: int | None = None,
        crit_proc: str | None = None,
    ) -> None:
        now_epoch = time.time()
        now_iso = utc_now_iso()
        parent_folder = os.path.dirname(raw_path)

        if event_type == "created" or prev_size == 0:
            added = final_size
        else:
            added = max(0, final_size - prev_size)
        self._record_folder_growth(parent_folder, added, now_epoch, now_iso)

        crit_bytes = self._critical_threshold_bytes()

        # Case 1: Provisional Critical alert was already emitted mid-write -> update settled row
        if crit_alert_id is not None:
            proc_name = crit_proc or self._process_finder(raw_path)
            free_bytes = self._current_free_bytes()
            if crit_event_id is not None:
                self.db.update_file_event_settled(
                    event_id=crit_event_id,
                    size_bytes=final_size,
                    event_type=event_type,
                    severity="critical",
                    process_name=proc_name,
                    timestamp=now_iso,
                )
            self.db.update_critical_alert_settled(
                alert_id=crit_alert_id,
                size_bytes=final_size,
                free_bytes=free_bytes,
                process_name=proc_name,
                message=f"Critical file settled ({_fmt_size_short(final_size)})",
                timestamp=now_iso,
            )
            return

        # Case 2: Crossed Critical threshold cleanly at settle time
        if final_size >= crit_bytes:
            proc_name = self._process_finder(raw_path)
            if self._allow_rate_limit(now_epoch):
                self.db.record_file_event(
                    path=raw_path,
                    parent_folder=parent_folder,
                    size_bytes=final_size,
                    event_type=event_type,
                    tag=get_file_tag(raw_path),
                    timestamp=now_iso,
                    severity="critical",
                    process_name=proc_name,
                )
            if self._allow_critical_cooldown(norm, now_epoch):
                free_bytes = self._current_free_bytes()
                self.db.record_critical_alert(
                    path=raw_path,
                    size_bytes=final_size,
                    free_bytes=free_bytes,
                    process_name=proc_name,
                    message=f"Critical file settled ({_fmt_size_short(final_size)})",
                    settled=True,
                    timestamp=now_iso,
                )
                self._dispatch_toast_async(raw_path, final_size, free_bytes, proc_name)
            return

        # Case 3: Info-tier size check
        if not self.matches_size_filter(final_size):
            return
        if not self._allow_rate_limit(now_epoch):
            return

        self.db.record_file_event(
            path=raw_path,
            parent_folder=parent_folder,
            size_bytes=final_size,
            event_type=event_type,
            tag=get_file_tag(raw_path),
            timestamp=now_iso,
            severity="info",
        )

    def _record_folder_growth(
        self,
        parent_folder: str,
        added_bytes: int,
        now_epoch: float,
        now_iso: str,
    ) -> None:
        if added_bytes <= 0:
            return
        settings = self.db.get_settings()
        window_sec = max(10, int(settings.get("folder_growth_window_sec", 300)))
        threshold_bytes = int(float(settings.get("folder_growth_threshold_mb", 10.0)) * MB)

        norm_parent = normalize_path(parent_folder)
        alert_payload: tuple[str, int, int, int] | None = None

        with self._growth_lock:
            dq = self._folder_growth.setdefault(norm_parent, deque())
            dq.append((now_epoch, added_bytes))
            cutoff = now_epoch - window_sec
            while dq and dq[0][0] < cutoff:
                dq.popleft()

            total_bytes = sum(b for _, b in dq)
            if total_bytes >= threshold_bytes:
                last_alert = self._last_folder_alert.get(norm_parent, 0.0)
                if (now_epoch - last_alert) >= window_sec:
                    self._last_folder_alert[norm_parent] = now_epoch
                    alert_payload = (parent_folder, total_bytes, window_sec, len(dq))

        if alert_payload is not None:
            folder_path, total_bytes, win_s, file_count = alert_payload
            self.db.record_growth_alert(
                folder_path=folder_path,
                bytes_added=total_bytes,
                window_seconds=win_s,
                file_count=file_count,
                timestamp=now_iso,
            )

    # ------------------------------------------------------------------
    # Scheduler, Disk Usage, Snapshots, Reconciliation
    # ------------------------------------------------------------------

    def trigger_snapshot(self, force: bool = True) -> bool:
        if force:
            if self._snapshot_lock.locked():
                return False
            threading.Thread(target=self.run_snapshot, name="manual-snapshot", daemon=True).start()
            return True
        self._snapshot_trigger.set()
        return True

    def trigger_reconcile(self) -> None:
        self._reconcile_trigger.set()

    def _scheduler_loop(self) -> None:
        last_snapshot = 0.0 if self.enable_initial_snapshot else time.monotonic()
        last_reconcile = time.monotonic()

        while not self._stop_event.is_set():
            settings = self.db.get_settings()
            snap_interval = max(1, int(settings.get("snapshot_interval_min", 30))) * 60.0
            rec_interval = max(1, int(settings.get("reconcile_interval_min", 15))) * 60.0

            now_mono = time.monotonic()

            if self._observers:
                dead = any(not obs.is_alive() for obs in self._observers)
                self.watcher_alive = not dead
                if dead and not self._stop_event.is_set():
                    logger.warning("Watchdog observer stopped unexpectedly; restarting...")
                    for obs in self._observers:
                        try:
                            obs.stop()
                        except Exception:
                            pass
                    self._start_observers()

            if self._snapshot_trigger.is_set() or (now_mono - last_snapshot) >= snap_interval:
                self._snapshot_trigger.clear()
                self.run_snapshot()
                last_snapshot = time.monotonic()

            if self._reconcile_trigger.is_set() or (now_mono - last_reconcile) >= rec_interval:
                self._reconcile_trigger.clear()
                self.run_reconciliation()
                last_reconcile = time.monotonic()

            self._stop_event.wait(5.0)

    def record_disk_usage(self) -> dict[str, int] | None:
        try:
            usage = psutil.disk_usage(self.snapshot_drive)
            self.db.record_disk_usage(
                drive=self.snapshot_drive,
                total_bytes=usage.total,
                used_bytes=usage.used,
                free_bytes=usage.free,
                timestamp=utc_now_iso(),
            )
            return {
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
            }
        except (PermissionError, OSError):
            logger.exception("Failed to read disk usage for %s", self.snapshot_drive)
            return None

    def run_snapshot(self) -> bool:
        if not self._snapshot_lock.acquire(blocking=False):
            return False
        t0 = time.monotonic()
        with self._snapshot_state_lock:
            self._snapshot_running = True
            self._last_snapshot_error = None
        try:
            disk = self.record_disk_usage()
            now_iso = utc_now_iso()
            snapshot_id = uuid.uuid4().hex[:12]

            top_sizes: list[tuple[str, int]] = []
            sub_sizes: list[tuple[str, int]] = []

            try:
                entries = list(os.scandir(self.snapshot_drive))
            except (PermissionError, OSError) as exc:
                with self._snapshot_state_lock:
                    self._last_snapshot_error = str(exc)
                logger.exception("Cannot scan drive %s for snapshot", self.snapshot_drive)
                return False

            for entry in entries:
                if self._stop_event.is_set():
                    return False
                try:
                    if not entry.is_dir(follow_symlinks=False) or is_reparse_point(entry):
                        continue
                except (PermissionError, OSError):
                    continue

                if self.is_excluded(entry.path):
                    continue

                dir_total = 0
                try:
                    sub_entries = list(os.scandir(entry.path))
                except (PermissionError, OSError):
                    continue

                for sub in sub_entries:
                    if self._stop_event.is_set():
                        return False
                    try:
                        if is_reparse_point(sub):
                            continue
                        if sub.is_file(follow_symlinks=False):
                            dir_total += sub.stat(follow_symlinks=False).st_size
                        elif sub.is_dir(follow_symlinks=False):
                            if self.is_excluded(sub.path):
                                continue
                            s_size = self._walk_dir_size(sub.path)
                            dir_total += s_size
                            sub_sizes.append((sub.path, s_size))
                    except (PermissionError, OSError):
                        continue

                top_sizes.append((entry.path, dir_total))

            sub_sizes.sort(key=lambda x: x[1], reverse=True)
            rows: list[tuple[str, str, int, int, str]] = [
                (snapshot_id, path, size, 1, now_iso) for path, size in top_sizes
            ]
            rows.extend((snapshot_id, path, size, 2, now_iso) for path, size in sub_sizes[:25])
            self.db.record_snapshot_batch(rows)

            dur = round(time.monotonic() - t0, 2)
            self.last_snapshot_duration_sec = dur
            with self._snapshot_state_lock:
                self._last_snapshot_at = now_iso
                self._last_snapshot_folder_count = len(rows)

            free_gb = (disk["free_bytes"] / (1024 ** 3)) if disk else 0.0
            logger.info("Snapshot %s complete: %d folders, free=%.2f GB", snapshot_id, len(rows), free_gb)
            return True
        except Exception as exc:
            with self._snapshot_state_lock:
                self._last_snapshot_error = str(exc)
            logger.exception("Snapshot failed")
            return False
        finally:
            with self._snapshot_state_lock:
                self._snapshot_running = False
            self._snapshot_lock.release()
            self._prune_memory_caches()
            gc.collect()

    def _walk_dir_size(self, root_dir: str) -> int:
        total = 0
        stack = [root_dir]
        while stack:
            if self._stop_event.is_set():
                break
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if is_reparse_point(entry):
                                continue
                            if entry.is_file(follow_symlinks=False):
                                total += entry.stat(follow_symlinks=False).st_size
                            elif entry.is_dir(follow_symlinks=False):
                                if not self.is_excluded(entry.path):
                                    stack.append(entry.path)
                        except (PermissionError, OSError):
                            continue
            except (PermissionError, OSError):
                continue
        return total

    def run_reconciliation(self, target_dir: str | None = None) -> int:
        roots = [target_dir] if target_dir else list(self.watch_roots)
        now_epoch = time.time()
        now_iso = utc_now_iso()
        recovered = 0
        stack = list(roots)
        crit_bytes = self._critical_threshold_bytes()

        while stack:
            if self._stop_event.is_set():
                break
            cur = stack.pop()
            if self.is_excluded(cur):
                continue
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if is_reparse_point(entry):
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if not self.is_excluded(entry.path):
                                    stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                if self.is_excluded(entry.path):
                                    continue
                                st = entry.stat(follow_symlinks=False)
                                if st.st_size <= 0:
                                    continue
                                if st.st_mtime < self._start_time:
                                    continue
                                if (now_epoch - st.st_mtime) < self.debounce_seconds:
                                    continue
                                norm = normalize_path(entry.path)
                                with self._pending_lock:
                                    if norm in self._pending:
                                        continue
                                with self._seen_lock:
                                    sig = (st.st_size, st.st_mtime_ns)
                                    prev = self._seen_files.get(norm)
                                    if prev == sig:
                                        continue
                                    prev_size = prev[0] if prev else 0
                                    self._record_seen_file_locked(norm, sig)
                                parent_folder = os.path.dirname(entry.path)
                                added = max(0, st.st_size - prev_size) if prev_size else st.st_size
                                self._record_folder_growth(parent_folder, added, now_epoch, now_iso)

                                is_crit = st.st_size >= crit_bytes
                                if is_crit or (self.matches_size_filter(st.st_size) and self._allow_rate_limit(now_epoch)):
                                    self.db.record_file_event(
                                        path=entry.path,
                                        parent_folder=parent_folder,
                                        size_bytes=st.st_size,
                                        event_type="reconciled",
                                        tag=get_file_tag(entry.path),
                                        timestamp=now_iso,
                                        severity="critical" if is_crit else "info",
                                    )
                                    recovered += 1
                                    if is_crit and self._allow_critical_cooldown(norm, now_epoch):
                                        free_bytes = self._current_free_bytes()
                                        self.db.record_critical_alert(
                                            path=entry.path,
                                            size_bytes=st.st_size,
                                            free_bytes=free_bytes,
                                            process_name=None,
                                            message=f"Critical file recovered ({_fmt_size_short(st.st_size)})",
                                            settled=True,
                                            timestamp=now_iso,
                                        )
                                        self._dispatch_toast_async(entry.path, st.st_size, free_bytes, None)
                        except (PermissionError, OSError):
                            continue
            except (PermissionError, OSError):
                continue

        if recovered:
            logger.info("Reconciliation recovered %d missed file events", recovered)
        self._prune_memory_caches()
        gc.collect()
        return recovered
