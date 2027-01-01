"""SQLite WAL database manager with single-writer thread, SSE event bus, tiered alerts, and Away Mode queries."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import queue
import sqlite3
import threading
import time
from typing import Any, Callable, Iterable, Sequence

logger = logging.getLogger("win11_monitor.database")

APP_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = APP_DIR / "monitor.db"

DEFAULT_EXCLUSIONS = [
    r"C:\Windows\WinSxS",
    r"C:\$Recycle.Bin",
    r"C:\System Volume Information",
    r"*\AppData\Local\Google\Chrome\User Data\*\Cache*",
    r"*\AppData\Local\Google\Chrome\User Data\*\Code Cache*",
    r"*\AppData\Local\Google\Chrome\User Data\*\GPUCache*",
    r"*\AppData\Local\Google\Chrome\User Data\*\DawnCache*",
    r"*\AppData\Local\Microsoft\Edge\User Data\*\Cache*",
    r"*\AppData\Local\Microsoft\Edge\User Data\*\Code Cache*",
    r"*\AppData\Local\Microsoft\Edge\User Data\*\GPUCache*",
    r"*\AppData\Local\Microsoft\Edge\User Data\*\DawnCache*",
    r"*\AppData\Local\Mozilla\Firefox\Profiles\*\cache2*",
    r"*\AppData\Local\BraveSoftware\Brave-Browser\User Data\*\Cache*",
    r"*\AppData\Local\BraveSoftware\Brave-Browser\User Data\*\Code Cache*",
    r"*\AppData\Local\Opera Software\*\Cache*",
    str(APP_DIR),
]

DEFAULT_SETTINGS: dict[str, Any] = {
    "threshold_mode": "gte",  # "gte" | "lt" | "range"
    "threshold_mb": 10.0,
    "info_threshold_mb": 10.0,
    "critical_threshold_mb": 100.0,
    "critical_alert_cooldown_sec": 300,
    "range_min_mb": 1.0,
    "range_max_mb": 50.0,
    "rate_limit_per_min": 120,
    "folder_growth_threshold_mb": 10.0,
    "folder_growth_window_sec": 300,
    "snapshot_interval_min": 60,
    "reconcile_interval_min": 30,
    "retention_days": 15,
    "away_hotkey": "Ctrl+Alt+Shift+L",
    "monitor_failed_logons": False,
    "exclusions": list(DEFAULT_EXCLUSIONS),
}

FAMILIAR_PROCESS_NAMES = {
    "system",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "sihost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "backgroundtaskhost.exe",
    "conhost.exe",
    "dllhost.exe",
    "ctfmon.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "wmiprvse.exe",
    "smartscreen.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "msmpeng.exe",
    "werfault.exe",
    "taskmgr.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "lockapp.exe",
    "logonui.exe",
    "textinputhost.exe",
    "widgets.exe",
    "widgetservice.exe",
    "webview2.exe",
    "msedgewebview2.exe",
    "msedge.exe",
    "chrome.exe",
    "firefox.exe",
    "brave.exe",
    "code.exe",
    "wt.exe",
    "windowsterminal.exe",
    "openconsole.exe",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "python.exe",
    "pythonw.exe",
    "msiexec.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "wuauclt.exe",
    "usoclient.exe",
    "mousocoreworker.exe",
    "compattelrunner.exe",
    "onedrive.exe",
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS heartbeat (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    pid INTEGER NOT NULL,
    status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_heartbeat_ts ON heartbeat(timestamp DESC);

CREATE TABLE IF NOT EXISTS file_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    parent_folder TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    tag TEXT,
    severity TEXT NOT NULL DEFAULT 'info',
    process_name TEXT,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_file_events_ts ON file_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_file_events_path ON file_events(path);
CREATE INDEX IF NOT EXISTS idx_file_events_parent ON file_events(parent_folder);

CREATE TABLE IF NOT EXISTS critical_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    free_bytes INTEGER NOT NULL,
    process_name TEXT,
    severity TEXT NOT NULL DEFAULT 'critical',
    message TEXT,
    settled INTEGER NOT NULL DEFAULT 0,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    acknowledged_at TEXT,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_critical_alerts_ts ON critical_alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_critical_alerts_ack ON critical_alerts(acknowledged);

CREATE TABLE IF NOT EXISTS folder_growth_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_path TEXT NOT NULL,
    bytes_added INTEGER NOT NULL,
    window_seconds INTEGER NOT NULL,
    file_count INTEGER NOT NULL,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_growth_alerts_ts ON folder_growth_alerts(timestamp DESC);

CREATE TABLE IF NOT EXISTS folder_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id TEXT NOT NULL,
    folder_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    depth INTEGER NOT NULL,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_sid ON folder_snapshots(snapshot_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_ts ON folder_snapshots(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_snapshots_path ON folder_snapshots(folder_path);

CREATE TABLE IF NOT EXISTS disk_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    drive TEXT NOT NULL,
    total_bytes INTEGER NOT NULL,
    used_bytes INTEGER NOT NULL,
    free_bytes INTEGER NOT NULL,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_disk_history_ts ON disk_history(timestamp DESC);

CREATE TABLE IF NOT EXISTS away_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    detail TEXT,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_away_events_ts ON away_events(timestamp DESC);

CREATE TABLE IF NOT EXISTS window_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    activity_key TEXT UNIQUE NOT NULL,
    session_id TEXT NOT NULL,
    window_title TEXT NOT NULL,
    process_name TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT NOT NULL,
    duration_seconds REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_window_activity_started ON window_activity(started_at DESC);

CREATE TABLE IF NOT EXISTS process_launches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    process_name TEXT NOT NULL,
    exe_path TEXT,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_process_launches_ts ON process_launches(timestamp DESC);

CREATE TABLE IF NOT EXISTS volume_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    drive_name TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_volume_events_ts ON volume_events(timestamp DESC);

CREATE TABLE IF NOT EXISTS away_file_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    path TEXT NOT NULL,
    event_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_away_file_events_ts ON away_file_events(timestamp DESC);
"""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (seconds precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_timestamp(value: Any) -> str:
    """Normalize ISO strings or epoch float strings into ISO-8601 UTC strings."""
    if value is None:
        return utc_now_iso()
    s = str(value).strip()
    if not s:
        return utc_now_iso()
    try:
        epoch = float(s)
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds")
    except ValueError:
        return s


def classify_process_familiarity(process_name: str, exe_path: str | None) -> tuple[bool, str | None]:
    """Return (flagged, flag_reason) for newly launched processes during Away Mode."""
    pname = (process_name or "").strip().lower()
    epath = (exe_path or "").strip().lower()

    suspicious_dirs = (
        "\\temp\\",
        "\\tmp\\",
        "\\downloads\\",
        "\\desktop\\",
        "\\documents\\",
        "\\pictures\\",
        "\\public\\",
        "\\appdata\\local\\temp\\",
    )
    if epath and any(seg in epath for seg in suspicious_dirs):
        return True, "Unfamiliar Process (User/Temp Path)"

    if pname and pname not in FAMILIAR_PROCESS_NAMES:
        # Check if located inside core Windows system directories
        if epath and (
            epath.startswith("c:\\windows\\system32\\")
            or epath.startswith("c:\\windows\\syswow64\\")
        ):
            return False, None
        return True, "Unfamiliar Process"
    return False, None


class EventBus:
    """Thread-safe pub/sub event bus bridging sync worker threads to async SSE streams."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = []

    def subscribe(self, loop: asyncio.AbstractEventLoop, maxsize: int = 200) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=maxsize)
        with self._lock:
            self._subscribers.append((loop, q))
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers = [(lp, sub_q) for lp, sub_q in self._subscribers if sub_q is not q]

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def publish(self, event_type: str, data: Any) -> None:
        msg = {"event": event_type, "data": data}
        with self._lock:
            subs = list(self._subscribers)
        dead: list[asyncio.Queue[dict[str, Any]]] = []
        for loop, q in subs:
            if loop.is_closed():
                dead.append(q)
                continue
            try:
                loop.call_soon_threadsafe(self._push_nonblocking, q, msg)
            except RuntimeError:
                dead.append(q)
        if dead:
            with self._lock:
                self._subscribers = [(lp, sub_q) for lp, sub_q in self._subscribers if sub_q not in dead]

    @staticmethod
    def _push_nonblocking(q: asyncio.Queue[dict[str, Any]], msg: dict[str, Any]) -> None:
        if q.full():
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            q.put_nowait(msg)
        except asyncio.QueueFull:
            pass


@dataclass
class _WriteOp:
    table: str
    sql: str
    params: Any
    full_sync: bool = False
    many: bool = False
    done_event: threading.Event | None = field(default=None, repr=False)
    error: BaseException | None = field(default=None, repr=False)
    lastrowid: int | None = field(default=None, repr=False)
    on_commit: Callable[[int | None], None] | None = field(default=None, repr=False)


class MonitorDatabase:
    """Thread-safe SQLite WAL manager with dedicated single-writer thread and SSE EventBus."""

    def __init__(
        self,
        db_path: Path | str = DEFAULT_DB_PATH,
        batch_size: int = 100,
        flush_interval: float = 0.5,
        event_bus: EventBus | None = None,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self.event_bus = event_bus if event_bus is not None else EventBus()
        self._queue: queue.Queue[_WriteOp | None] = queue.Queue()
        self._stop_event = threading.Event()
        self._writer_thread: threading.Thread | None = None
        self._started = False
        self._settings_lock = threading.Lock()
        self._cached_settings: dict[str, Any] = dict(DEFAULT_SETTINGS)

    def get_excluded_db_paths(self) -> list[Path]:
        return [
            self.db_path,
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
        ]

    def init_db(self) -> None:
        """Create schema, apply additive migrations, enable WAL mode, and seed default settings."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA cache_size=-2048;")
            conn.execute("PRAGMA journal_size_limit=1048576;")
            conn.execute("PRAGMA wal_autocheckpoint=200;")
            conn.executescript(SCHEMA_SQL)

            # Additive column migrations for pre-existing DBs
            cols = {r[1] for r in conn.execute("PRAGMA table_info(file_events)").fetchall()}
            if "severity" not in cols:
                conn.execute("ALTER TABLE file_events ADD COLUMN severity TEXT NOT NULL DEFAULT 'info'")
            if "process_name" not in cols:
                conn.execute("ALTER TABLE file_events ADD COLUMN process_name TEXT")

            now = utc_now_iso()
            for key, value in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, json.dumps(value), now),
                )
            conn.commit()
        finally:
            conn.close()

        self.reload_settings()

    def start(self) -> None:
        if self._started:
            return
        self.init_db()
        self._stop_event.clear()
        self._writer_thread = threading.Thread(
            target=self._writer_loop,
            name="sqlite-writer",
            daemon=True,
        )
        self._writer_thread.start()
        self._started = True
        logger.info("SQLite writer thread started (db=%s)", self.db_path)

    def stop(self, timeout: float = 10.0) -> None:
        if not self._started:
            return
        self.flush(timeout=min(timeout, 5.0))
        self._stop_event.set()
        self._queue.put(None)
        if self._writer_thread is not None:
            self._writer_thread.join(timeout=timeout)
        self._started = False
        logger.info("SQLite writer thread stopped")

    def flush(self, timeout: float = 5.0) -> bool:
        if not self._started:
            return True
        done = threading.Event()
        op = _WriteOp(table="_flush", sql="", params=(), full_sync=False, done_event=done)
        self._queue.put(op)
        ok = done.wait(timeout=timeout)
        if ok and op.error is not None:
            raise op.error
        return ok

    def queue_size(self) -> int:
        return self._queue.qsize()

    def _connect_read(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA cache_size=-2048;")
        conn.execute("PRAGMA query_only=ON;")
        return conn

    def get_wal_mode(self) -> str:
        conn = self._connect_read()
        try:
            return str(conn.execute("PRAGMA journal_mode;").fetchone()[0])
        finally:
            conn.close()

    def get_pragmas(self) -> dict[str, Any]:
        conn = self._connect_read()
        try:
            jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            sync = conn.execute("PRAGMA synchronous;").fetchone()[0]
            return {"journal_mode": jm, "synchronous": sync}
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Write Queue & Single Writer Loop
    # ------------------------------------------------------------------

    def enqueue_write(
        self,
        table: str,
        sql: str,
        params: Sequence[Any] | Iterable[Sequence[Any]] = (),
        full_sync: bool = False,
        many: bool = False,
        wait: bool = False,
        timeout: float = 10.0,
        on_commit: Callable[[int | None], None] | None = None,
    ) -> int | None:
        done = threading.Event() if wait else None
        op = _WriteOp(
            table=table,
            sql=sql,
            params=params,
            full_sync=full_sync,
            many=many,
            done_event=done,
            on_commit=on_commit,
        )
        self._queue.put(op)
        if wait and done is not None:
            if not done.wait(timeout=timeout):
                raise TimeoutError(f"Timed out waiting for DB write to {table}")
            if op.error is not None:
                raise op.error
            return op.lastrowid
        return None

    def _writer_loop(self) -> None:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA cache_size=-2048;")
            conn.execute("PRAGMA journal_size_limit=1048576;")
            conn.execute("PRAGMA wal_autocheckpoint=200;")

            batch: list[_WriteOp] = []
            last_flush = time.monotonic()

            while True:
                wait_for = max(0.05, self.flush_interval - (time.monotonic() - last_flush))
                try:
                    item = self._queue.get(timeout=wait_for)
                except queue.Empty:
                    item = None

                if item is None:
                    if batch:
                        self._flush_batch(conn, batch)
                        batch.clear()
                        last_flush = time.monotonic()
                    if self._stop_event.is_set() and self._queue.empty():
                        break
                    continue

                batch.append(item)
                if (
                    item.full_sync
                    or item.done_event is not None
                    or item.on_commit is not None
                    or len(batch) >= self.batch_size
                    or (time.monotonic() - last_flush) >= self.flush_interval
                ):
                    self._flush_batch(conn, batch)
                    batch.clear()
                    last_flush = time.monotonic()
        except Exception:
            logger.exception("Fatal error in SQLite writer thread")
        finally:
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass

    def _flush_batch(self, conn: sqlite3.Connection, batch: list[_WriteOp]) -> None:
        normal_ops = [op for op in batch if not op.full_sync]
        full_ops = [op for op in batch if op.full_sync]
        if normal_ops:
            self._execute_ops(conn, normal_ops, sync_mode="NORMAL")
        if full_ops:
            self._execute_ops(conn, full_ops, sync_mode="FULL")

    def _execute_ops(self, conn: sqlite3.Connection, ops: list[_WriteOp], sync_mode: str) -> None:
        err: BaseException | None = None
        compact_requested = False
        try:
            conn.execute(f"PRAGMA synchronous={sync_mode};")
            with conn:
                for op in ops:
                    if op.table == "_compact":
                        compact_requested = True
                        continue
                    if not op.sql:
                        continue
                    if op.many:
                        conn.executemany(op.sql, op.params)
                    else:
                        cur = conn.execute(op.sql, op.params)
                        op.lastrowid = cur.lastrowid
            if compact_requested:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                freelist = conn.execute("PRAGMA freelist_count;").fetchone()[0]
                if freelist and int(freelist) > 64:
                    conn.execute("VACUUM;")
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        except BaseException as exc:
            err = exc
            logger.exception("Error flushing DB batch (%s)", sync_mode)
        finally:
            for op in ops:
                if err is not None:
                    op.error = err
                elif op.on_commit is not None:
                    try:
                        op.on_commit(op.lastrowid)
                    except Exception:
                        logger.exception("Error in DB on_commit callback for %s", op.table)
                if op.done_event is not None:
                    op.done_event.set()

    # ------------------------------------------------------------------
    # System State & Settings
    # ------------------------------------------------------------------

    def get_system_state(self, key: str, default: str | None = None) -> str | None:
        conn = self._connect_read()
        try:
            row = conn.execute("SELECT value FROM system_state WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default
        finally:
            conn.close()

    def set_system_state(self, key: str, value: str, wait: bool = False) -> None:
        self.enqueue_write(
            table="system_state",
            sql=(
                "INSERT INTO system_state (key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at"
            ),
            params=(key, value, utc_now_iso()),
            full_sync=True,
            wait=wait,
        )

    def reload_settings(self) -> dict[str, Any]:
        conn = self._connect_read()
        try:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            loaded = dict(DEFAULT_SETTINGS)
            for row in rows:
                k = row["key"]
                if k not in DEFAULT_SETTINGS:
                    continue
                try:
                    loaded[k] = json.loads(row["value"])
                except Exception:
                    pass
            # Sync info_threshold_mb and threshold_mb if only one was customized
            if "info_threshold_mb" not in {r["key"] for r in rows} and "threshold_mb" in loaded:
                loaded["info_threshold_mb"] = loaded["threshold_mb"]
            with self._settings_lock:
                self._cached_settings = loaded
            return dict(loaded)
        finally:
            conn.close()

    def get_settings(self) -> dict[str, Any]:
        with self._settings_lock:
            out = dict(self._cached_settings)
            out["exclusions"] = list(self._cached_settings.get("exclusions", []))
            return out

    def update_settings(self, updates: dict[str, Any], wait: bool = True) -> dict[str, Any]:
        merged_updates = dict(updates)
        if "info_threshold_mb" in merged_updates and "threshold_mb" not in merged_updates:
            merged_updates["threshold_mb"] = merged_updates["info_threshold_mb"]
        elif "threshold_mb" in merged_updates and "info_threshold_mb" not in merged_updates:
            merged_updates["info_threshold_mb"] = merged_updates["threshold_mb"]

        now = utc_now_iso()
        rows: list[tuple[str, str, str]] = []
        valid_updates: dict[str, Any] = {}
        for k, v in merged_updates.items():
            if k in DEFAULT_SETTINGS:
                valid_updates[k] = v
                rows.append((k, json.dumps(v), now))

        if rows:
            self.enqueue_write(
                table="settings",
                sql=(
                    "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at"
                ),
                params=rows,
                full_sync=True,
                many=True,
                wait=wait,
            )
            with self._settings_lock:
                self._cached_settings.update(valid_updates)
        return self.get_settings()

    # ------------------------------------------------------------------
    # Heartbeat & Retention
    # ------------------------------------------------------------------

    def record_heartbeat(
        self,
        status: str = "running",
        pid: int | None = None,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        proc_id = int(pid or os.getpid())

        def _pub(rowid: int | None) -> None:
            self.event_bus.publish(
                "heartbeat",
                {"id": rowid, "timestamp": ts, "pid": proc_id, "status": status},
            )

        self.enqueue_write(
            table="heartbeat",
            sql="INSERT INTO heartbeat (timestamp, pid, status) VALUES (?, ?, ?)",
            params=(ts, proc_id, status),
            full_sync=False,
            on_commit=_pub,
        )

    def query_latest_heartbeat(self) -> dict[str, Any] | None:
        conn = self._connect_read()
        try:
            row = conn.execute(
                "SELECT id, timestamp, pid, status FROM heartbeat ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            item = dict(row)
            item["timestamp"] = _normalize_timestamp(item["timestamp"])
            return item
        finally:
            conn.close()

    def prune_old_records(self, retention_days: int | None = None, wait: bool = False) -> None:
        days = retention_days if retention_days is not None else int(self.get_settings().get("retention_days", 15))
        cutoff_dt = datetime.now(timezone.utc) - timedelta(days=max(1, days))
        cutoff_iso = cutoff_dt.isoformat(timespec="seconds")
        cutoff_epoch = cutoff_dt.timestamp()

        for table, ts_col in (
            ("file_events", "timestamp"),
            ("critical_alerts", "timestamp"),
            ("folder_growth_alerts", "timestamp"),
            ("folder_snapshots", "timestamp"),
            ("disk_history", "timestamp"),
            ("away_events", "timestamp"),
            ("window_activity", "started_at"),
            ("process_launches", "timestamp"),
            ("volume_events", "timestamp"),
            ("away_file_events", "timestamp"),
        ):
            self.enqueue_write(
                table=table,
                sql=(
                    f"DELETE FROM {table} WHERE "
                    f"(({ts_col} LIKE '20%' OR {ts_col} LIKE '19%') AND {ts_col} < ?) OR "
                    f"(({ts_col} NOT LIKE '20%' AND {ts_col} NOT LIKE '19%') AND CAST({ts_col} AS REAL) < ?)"
                ),
                params=(cutoff_iso, cutoff_epoch),
                full_sync=False,
            )

        # Keep heartbeat compact (only latest 50 rows needed for lifecycle/status checks)
        self.enqueue_write(
            table="heartbeat",
            sql="DELETE FROM heartbeat WHERE id NOT IN (SELECT id FROM heartbeat ORDER BY id DESC LIMIT 50)",
            params=(),
            full_sync=False,
        )
        self.enqueue_write(
            table="_compact",
            sql="",
            params=(),
            full_sync=False,
            wait=wait,
        )

    # ------------------------------------------------------------------
    # File Events, Tiered Critical Alerts, Growth Alerts, Snapshots
    # ------------------------------------------------------------------

    def record_file_event(
        self,
        path: str,
        parent_folder: str,
        size_bytes: int,
        event_type: str,
        tag: str | None = None,
        timestamp: str | None = None,
        severity: str = "info",
        process_name: str | None = None,
        wait: bool = False,
    ) -> int | None:
        ts = timestamp or utc_now_iso()
        sz = int(size_bytes)

        def _pub(rowid: int | None) -> None:
            self.event_bus.publish(
                "file_event",
                {
                    "id": rowid,
                    "path": path,
                    "parent_folder": parent_folder,
                    "size_bytes": sz,
                    "event_type": event_type,
                    "tag": tag,
                    "severity": severity,
                    "process_name": process_name,
                    "timestamp": ts,
                    "updated": False,
                },
            )

        return self.enqueue_write(
            table="file_events",
            sql=(
                "INSERT INTO file_events (path, parent_folder, size_bytes, event_type, tag, severity, process_name, timestamp) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            ),
            params=(path, parent_folder, sz, event_type, tag, severity, process_name, ts),
            full_sync=False,
            wait=wait,
            on_commit=_pub,
        )

    def update_file_event_settled(
        self,
        event_id: int,
        size_bytes: int,
        event_type: str | None = None,
        severity: str = "critical",
        process_name: str | None = None,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        sz = int(size_bytes)

        def _pub(_rowid: int | None) -> None:
            row = self.get_event_by_id(event_id)
            if row:
                row["updated"] = True
                self.event_bus.publish("file_event", row)

        if event_type is not None:
            self.enqueue_write(
                table="file_events",
                sql=(
                    "UPDATE file_events SET size_bytes=?, event_type=?, severity=?, "
                    "process_name=COALESCE(?, process_name), timestamp=? WHERE id=?"
                ),
                params=(sz, event_type, severity, process_name, ts, event_id),
                full_sync=False,
                wait=True,
                on_commit=_pub,
            )
        else:
            self.enqueue_write(
                table="file_events",
                sql=(
                    "UPDATE file_events SET size_bytes=?, severity=?, "
                    "process_name=COALESCE(?, process_name), timestamp=? WHERE id=?"
                ),
                params=(sz, severity, process_name, ts, event_id),
                full_sync=False,
                wait=True,
                on_commit=_pub,
            )

    def record_critical_alert(
        self,
        path: str,
        size_bytes: int,
        free_bytes: int,
        process_name: str | None = None,
        message: str | None = None,
        settled: bool = False,
        timestamp: str | None = None,
    ) -> int | None:
        ts = timestamp or utc_now_iso()
        sz = int(size_bytes)
        fb = int(free_bytes)
        st = 1 if settled else 0

        def _pub(rowid: int | None) -> None:
            self.event_bus.publish(
                "alert",
                {
                    "id": rowid,
                    "alert_kind": "critical_file",
                    "severity": "critical",
                    "path": path,
                    "size_bytes": sz,
                    "free_bytes": fb,
                    "process_name": process_name,
                    "message": message,
                    "settled": st,
                    "acknowledged": 0,
                    "timestamp": ts,
                    "unread_critical_count": self.get_unread_critical_count(),
                    "updated": False,
                },
            )

        return self.enqueue_write(
            table="critical_alerts",
            sql=(
                "INSERT INTO critical_alerts "
                "(path, size_bytes, free_bytes, process_name, severity, message, settled, acknowledged, timestamp) "
                "VALUES (?, ?, ?, ?, 'critical', ?, ?, 0, ?)"
            ),
            params=(path, sz, fb, process_name, message, st, ts),
            full_sync=True,
            wait=True,
            on_commit=_pub,
        )

    def update_critical_alert_settled(
        self,
        alert_id: int,
        size_bytes: int,
        free_bytes: int,
        process_name: str | None = None,
        message: str | None = None,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        sz = int(size_bytes)
        fb = int(free_bytes)

        def _pub(_rowid: int | None) -> None:
            row = self.get_critical_alert_by_id(alert_id)
            if row:
                row["alert_kind"] = "critical_file"
                row["unread_critical_count"] = self.get_unread_critical_count()
                row["updated"] = True
                self.event_bus.publish("alert", row)

        self.enqueue_write(
            table="critical_alerts",
            sql=(
                "UPDATE critical_alerts SET size_bytes=?, free_bytes=?, "
                "process_name=COALESCE(?, process_name), message=COALESCE(?, message), "
                "settled=1, timestamp=? WHERE id=?"
            ),
            params=(sz, fb, process_name, message, ts, alert_id),
            full_sync=True,
            wait=True,
            on_commit=_pub,
        )

    def get_critical_alert_by_id(self, alert_id: int) -> dict[str, Any] | None:
        conn = self._connect_read()
        try:
            row = conn.execute(
                "SELECT id, path, size_bytes, free_bytes, process_name, severity, message, settled, "
                "acknowledged, acknowledged_at, timestamp FROM critical_alerts WHERE id = ?",
                (alert_id,),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def query_critical_alerts(
        self,
        limit: int = 100,
        unacknowledged_only: bool = False,
    ) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            where = "WHERE acknowledged = 0" if unacknowledged_only else ""
            rows = conn.execute(
                f"SELECT id, path, size_bytes, free_bytes, process_name, severity, message, settled, "
                f"acknowledged, acknowledged_at, timestamp FROM critical_alerts {where} "
                f"ORDER BY acknowledged ASC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_unread_critical_count(self) -> int:
        conn = self._connect_read()
        try:
            row = conn.execute("SELECT COUNT(*) FROM critical_alerts WHERE acknowledged = 0").fetchone()
            return int(row[0] if row else 0)
        finally:
            conn.close()

    def acknowledge_alert(self, alert_id: int) -> bool:
        now = utc_now_iso()
        existing = self.get_critical_alert_by_id(alert_id)
        if not existing:
            return False

        def _pub(_rowid: int | None) -> None:
            self.event_bus.publish(
                "alert_ack",
                {"id": alert_id, "unread_critical_count": self.get_unread_critical_count()},
            )

        self.enqueue_write(
            table="critical_alerts",
            sql="UPDATE critical_alerts SET acknowledged = 1, acknowledged_at = ? WHERE id = ?",
            params=(now, alert_id),
            full_sync=True,
            wait=True,
            on_commit=_pub,
        )
        return True

    def acknowledge_all_alerts(self) -> int:
        now = utc_now_iso()
        before = self.get_unread_critical_count()

        def _pub(_rowid: int | None) -> None:
            self.event_bus.publish(
                "alert_ack",
                {"id": "all", "unread_critical_count": 0},
            )

        self.enqueue_write(
            table="critical_alerts",
            sql="UPDATE critical_alerts SET acknowledged = 1, acknowledged_at = ? WHERE acknowledged = 0",
            params=(now,),
            full_sync=True,
            wait=True,
            on_commit=_pub,
        )
        return before

    def query_recent_file_events(
        self,
        limit: int = 100,
        offset: int = 0,
        search: str | None = None,
        tag: str | None = None,
        event_type: str | None = None,
        ext: str | None = None,
        folder: str | None = None,
        severity: str | None = None,
        sort: str = "time_desc",
    ) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            clauses: list[str] = []
            params: list[Any] = []
            if search:
                clauses.append("LOWER(path) LIKE ?")
                params.append(f"%{search.lower()}%")
            if tag:
                clauses.append("tag = ?")
                params.append(tag)
            if event_type:
                clauses.append("event_type = ?")
                params.append(event_type)
            if severity:
                clauses.append("severity = ?")
                params.append(severity)
            if ext:
                clean_ext = ext.strip().lower()
                if clean_ext and not clean_ext.startswith("."):
                    clean_ext = f".{clean_ext}"
                if clean_ext:
                    clauses.append("LOWER(path) LIKE ?")
                    params.append(f"%{clean_ext}")
            if folder:
                clean_folder = folder.strip().rstrip("\\/").lower()
                if clean_folder:
                    clauses.append("(LOWER(parent_folder) = ? OR LOWER(parent_folder) LIKE ?)")
                    params.extend([clean_folder, f"{clean_folder}\\%"])

            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            order_map = {
                "time_desc": "timestamp DESC, id DESC",
                "time_asc": "timestamp ASC, id ASC",
                "size_desc": "size_bytes DESC, id DESC",
                "size_asc": "size_bytes ASC, id ASC",
                "severity_desc": "CASE severity WHEN 'critical' THEN 0 ELSE 1 END ASC, timestamp DESC, id DESC",
            }
            order_by = order_map.get(sort, "timestamp DESC, id DESC")
            sql = (
                f"SELECT id, path, parent_folder, size_bytes, event_type, tag, severity, process_name, timestamp "
                f"FROM file_events {where} ORDER BY {order_by} LIMIT ? OFFSET ?"
            )
            params.extend([limit, offset])
            rows = conn.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["timestamp"] = _normalize_timestamp(d["timestamp"])
                out.append(d)
            return out
        finally:
            conn.close()

    def event_path_exists(self, path: str) -> bool:
        conn = self._connect_read()
        try:
            norm = os.path.normcase(os.path.normpath(path))
            row = conn.execute(
                "SELECT 1 FROM file_events WHERE LOWER(path) = LOWER(?) OR path = ? LIMIT 1",
                (norm, path),
            ).fetchone()
            if row is not None:
                return True
            row2 = conn.execute(
                "SELECT 1 FROM critical_alerts WHERE LOWER(path) = LOWER(?) OR path = ? LIMIT 1",
                (norm, path),
            ).fetchone()
            return row2 is not None
        finally:
            conn.close()

    def get_event_by_id(self, event_id: int) -> dict[str, Any] | None:
        conn = self._connect_read()
        try:
            row = conn.execute(
                "SELECT id, path, parent_folder, size_bytes, event_type, tag, severity, process_name, timestamp "
                "FROM file_events WHERE id = ?",
                (event_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["timestamp"] = _normalize_timestamp(d["timestamp"])
            return d
        finally:
            conn.close()

    def get_cleanable_summary(self) -> dict[str, int]:
        conn = self._connect_read()
        try:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes
                FROM file_events
                WHERE id IN (
                    SELECT MAX(id)
                    FROM file_events
                    WHERE tag = 'Review / Safe to Clean'
                    GROUP BY LOWER(path)
                )
                """
            ).fetchone()
            return {
                "count": int(row["cnt"] or 0),
                "total_bytes": int(row["total_bytes"] or 0),
            }
        finally:
            conn.close()

    def record_growth_alert(
        self,
        folder_path: str,
        bytes_added: int,
        window_seconds: int = 300,
        file_count: int = 1,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        ba = int(bytes_added)
        ws = int(window_seconds)
        fc = int(file_count)

        def _pub(rowid: int | None) -> None:
            self.event_bus.publish(
                "alert",
                {
                    "id": rowid,
                    "alert_kind": "folder_growth",
                    "severity": "info",
                    "folder_path": folder_path,
                    "bytes_added": ba,
                    "window_seconds": ws,
                    "file_count": fc,
                    "timestamp": ts,
                    "unread_critical_count": self.get_unread_critical_count(),
                },
            )

        self.enqueue_write(
            table="folder_growth_alerts",
            sql=(
                "INSERT INTO folder_growth_alerts (folder_path, bytes_added, window_seconds, file_count, timestamp) "
                "VALUES (?, ?, ?, ?, ?)"
            ),
            params=(folder_path, ba, ws, fc, ts),
            full_sync=False,
            on_commit=_pub,
        )

    def query_recent_growth_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            rows = conn.execute(
                "SELECT id, folder_path, bytes_added, window_seconds, file_count, timestamp "
                "FROM folder_growth_alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["timestamp"] = _normalize_timestamp(d["timestamp"])
                out.append(d)
            return out
        finally:
            conn.close()

    def record_snapshot_batch(self, rows: list[tuple[str, str, int, int, str]]) -> None:
        if rows:
            def _pub(_rowid: int | None) -> None:
                self.event_bus.publish("snapshot", {"snapshot_id": rows[0][0], "count": len(rows)})

            self.enqueue_write(
                table="folder_snapshots",
                sql=(
                    "INSERT INTO folder_snapshots (snapshot_id, folder_path, size_bytes, depth, timestamp) "
                    "VALUES (?, ?, ?, ?, ?)"
                ),
                params=rows,
                full_sync=False,
                many=True,
                on_commit=_pub,
            )

    def query_latest_snapshots(self) -> dict[str, Any]:
        conn = self._connect_read()
        try:
            latest = conn.execute(
                "SELECT snapshot_id, timestamp FROM folder_snapshots ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if not latest:
                return {"snapshot_id": None, "timestamp": None, "folders": []}
            sid = latest["snapshot_id"]
            rows = conn.execute(
                "SELECT folder_path, size_bytes, depth, timestamp "
                "FROM folder_snapshots WHERE snapshot_id = ? ORDER BY depth ASC, size_bytes DESC",
                (sid,),
            ).fetchall()
            folders = []
            for r in rows:
                d = dict(r)
                d["timestamp"] = _normalize_timestamp(d["timestamp"])
                folders.append(d)
            return {
                "snapshot_id": sid,
                "timestamp": _normalize_timestamp(latest["timestamp"]),
                "folders": folders,
            }
        finally:
            conn.close()

    def query_top_growth_24h(self, limit: int = 10) -> dict[str, Any]:
        conn = self._connect_read()
        try:
            latest = conn.execute(
                "SELECT snapshot_id, timestamp FROM folder_snapshots ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if not latest:
                return {"has_baseline": False, "items": []}

            cutoff_iso = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
            baseline = conn.execute(
                "SELECT snapshot_id, timestamp FROM folder_snapshots "
                "WHERE timestamp >= ? AND snapshot_id != ? "
                "ORDER BY timestamp ASC, id ASC LIMIT 1",
                (cutoff_iso, latest["snapshot_id"]),
            ).fetchone()

            latest_rows = conn.execute(
                "SELECT folder_path, size_bytes, depth FROM folder_snapshots WHERE snapshot_id = ?",
                (latest["snapshot_id"],),
            ).fetchall()

            if not baseline:
                top_folders = sorted(latest_rows, key=lambda r: r["size_bytes"], reverse=True)[:limit]
                return {
                    "has_baseline": False,
                    "latest_timestamp": _normalize_timestamp(latest["timestamp"]),
                    "items": [
                        {
                            "folder_path": r["folder_path"],
                            "current_bytes": r["size_bytes"],
                            "previous_bytes": r["size_bytes"],
                            "delta_bytes": 0,
                            "depth": r["depth"],
                        }
                        for r in top_folders
                    ],
                }

            base_rows = conn.execute(
                "SELECT folder_path, size_bytes FROM folder_snapshots WHERE snapshot_id = ?",
                (baseline["snapshot_id"],),
            ).fetchall()
            base_map = {r["folder_path"]: r["size_bytes"] for r in base_rows}

            deltas = []
            for r in latest_rows:
                prev = base_map.get(r["folder_path"], 0)
                delta = r["size_bytes"] - prev
                deltas.append(
                    {
                        "folder_path": r["folder_path"],
                        "current_bytes": r["size_bytes"],
                        "previous_bytes": prev,
                        "delta_bytes": delta,
                        "depth": r["depth"],
                    }
                )
            deltas.sort(key=lambda x: x["delta_bytes"], reverse=True)
            return {
                "has_baseline": True,
                "baseline_timestamp": _normalize_timestamp(baseline["timestamp"]),
                "latest_timestamp": _normalize_timestamp(latest["timestamp"]),
                "items": deltas[:limit],
            }
        finally:
            conn.close()

    def record_disk_usage(
        self,
        drive: str,
        total_bytes: int,
        used_bytes: int,
        free_bytes: int,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        tb, ub, fb = int(total_bytes), int(used_bytes), int(free_bytes)

        def _pub(_rowid: int | None) -> None:
            self.event_bus.publish(
                "disk_usage",
                {"drive": drive, "total_bytes": tb, "used_bytes": ub, "free_bytes": fb, "timestamp": ts},
            )

        self.enqueue_write(
            table="disk_history",
            sql=(
                "INSERT INTO disk_history (drive, total_bytes, used_bytes, free_bytes, timestamp) "
                "VALUES (?, ?, ?, ?, ?)"
            ),
            params=(drive, tb, ub, fb, ts),
            full_sync=False,
            on_commit=_pub,
        )

    def query_disk_history(self, hours: int = 168) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            cutoff_iso = (datetime.now(timezone.utc) - timedelta(hours=max(1, hours))).isoformat(timespec="seconds")
            rows = conn.execute(
                "SELECT id, drive, total_bytes, used_bytes, free_bytes, timestamp "
                "FROM disk_history WHERE timestamp >= ? ORDER BY timestamp ASC, id ASC",
                (cutoff_iso,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["timestamp"] = _normalize_timestamp(d["timestamp"])
                out.append(d)
            return out
        finally:
            conn.close()

    def get_summary_stats(self) -> dict[str, Any]:
        conn = self._connect_read()
        try:
            cutoff_iso = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
            ev_count = conn.execute(
                "SELECT COUNT(*) FROM file_events WHERE timestamp >= ?",
                (cutoff_iso,),
            ).fetchone()[0]
            growth_alert_count = conn.execute(
                "SELECT COUNT(*) FROM folder_growth_alerts WHERE timestamp >= ?",
                (cutoff_iso,),
            ).fetchone()[0]
            crit_alert_count = conn.execute(
                "SELECT COUNT(*) FROM critical_alerts WHERE timestamp >= ?",
                (cutoff_iso,),
            ).fetchone()[0]
            unread_crit = conn.execute(
                "SELECT COUNT(*) FROM critical_alerts WHERE acknowledged = 0"
            ).fetchone()[0]
            total_events = conn.execute("SELECT COUNT(*) FROM file_events").fetchone()[0]
            hb = conn.execute(
                "SELECT id, timestamp, pid, status FROM heartbeat ORDER BY id DESC LIMIT 1"
            ).fetchone()
            latest_disk = conn.execute(
                "SELECT drive, total_bytes, used_bytes, free_bytes, timestamp FROM disk_history ORDER BY id DESC LIMIT 1"
            ).fetchone()
            oldest_24h = conn.execute(
                "SELECT free_bytes, timestamp FROM disk_history WHERE timestamp >= ? ORDER BY timestamp ASC, id ASC LIMIT 1",
                (cutoff_iso,),
            ).fetchone()

            free_delta = 0
            if latest_disk and oldest_24h:
                free_delta = int(latest_disk["free_bytes"]) - int(oldest_24h["free_bytes"])

            hb_dict = None
            if hb:
                hb_dict = dict(hb)
                hb_dict["timestamp"] = _normalize_timestamp(hb_dict["timestamp"])

            disk_dict = None
            if latest_disk:
                disk_dict = dict(latest_disk)
                disk_dict["timestamp"] = _normalize_timestamp(disk_dict["timestamp"])

            return {
                "events_24h": int(ev_count),
                "alerts_24h": int(growth_alert_count) + int(crit_alert_count),
                "growth_alerts_24h": int(growth_alert_count),
                "critical_alerts_24h": int(crit_alert_count),
                "unread_critical_count": int(unread_crit),
                "total_events": int(total_events),
                "last_heartbeat": hb_dict,
                "latest_disk": disk_dict,
                "free_space_delta_24h": free_delta,
                "queue_depth": self.queue_size(),
            }
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Away Mode Tables (synchronous=FULL) & Live SSE Publishing
    # ------------------------------------------------------------------

    @staticmethod
    def _classify_away_event(event_type: str, detail: str | None) -> tuple[str, bool, str | None]:
        et = (event_type or "").lower()
        if et in ("lock", "unlock", "arm", "arm_reaffirmed", "disarm"):
            cat = "lock_unlock"
        else:
            cat = "system"
        if et == "unclean_shutdown":
            return cat, True, "Unclean Shutdown"
        if et == "failed_logon":
            return cat, True, "Failed Logon (4625)"
        return cat, False, None

    def record_away_event(
        self,
        session_id: str,
        event_type: str,
        detail: str | None = None,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        cat, flagged, flag_reason = self._classify_away_event(event_type, detail)

        def _pub(rowid: int | None) -> None:
            self.event_bus.publish(
                "away_timeline",
                {
                    "uid": f"ev:{rowid}",
                    "category": cat,
                    "event_type": event_type,
                    "session_id": session_id,
                    "timestamp": ts,
                    "title": detail or event_type,
                    "detail": detail or "",
                    "meta": event_type,
                    "flagged": flagged,
                    "flag_reason": flag_reason,
                },
            )

        self.enqueue_write(
            table="away_events",
            sql="INSERT INTO away_events (session_id, event_type, detail, timestamp) VALUES (?, ?, ?, ?)",
            params=(session_id, event_type, detail, ts),
            full_sync=True,
            on_commit=_pub,
        )

    def query_away_events(self, limit: int = 100, session_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            if session_id:
                rows = conn.execute(
                    "SELECT id, session_id, event_type, detail, timestamp FROM away_events "
                    "WHERE session_id = ? ORDER BY id DESC LIMIT ?",
                    (session_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, session_id, event_type, detail, timestamp FROM away_events "
                    "ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def upsert_window_activity(
        self,
        activity_key: str,
        session_id: str,
        window_title: str,
        process_name: str,
        started_at: str,
        ended_at: str,
        duration_seconds: float,
    ) -> None:
        dur = float(duration_seconds)

        def _pub(_rowid: int | None) -> None:
            self.event_bus.publish(
                "away_timeline",
                {
                    "uid": f"win:{activity_key}",
                    "category": "windows",
                    "event_type": "window",
                    "session_id": session_id,
                    "timestamp": started_at,
                    "ended_at": ended_at,
                    "title": f"{process_name} — {window_title}",
                    "detail": window_title,
                    "meta": f"{dur:.1f}s",
                    "duration_seconds": dur,
                    "process_name": process_name,
                    "flagged": False,
                    "flag_reason": None,
                },
            )

        self.enqueue_write(
            table="window_activity",
            sql=(
                "INSERT INTO window_activity "
                "(activity_key, session_id, window_title, process_name, started_at, ended_at, duration_seconds) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(activity_key) DO UPDATE SET "
                "ended_at=excluded.ended_at, duration_seconds=excluded.duration_seconds"
            ),
            params=(activity_key, session_id, window_title, process_name, started_at, ended_at, dur),
            full_sync=True,
            on_commit=_pub,
        )

    def query_window_activity(self, limit: int = 100, session_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            if session_id:
                rows = conn.execute(
                    "SELECT id, activity_key, session_id, window_title, process_name, started_at, ended_at, duration_seconds "
                    "FROM window_activity WHERE session_id = ? ORDER BY id DESC LIMIT ?",
                    (session_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, activity_key, session_id, window_title, process_name, started_at, ended_at, duration_seconds "
                    "FROM window_activity ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def query_app_usage(self, session_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            if session_id:
                rows = conn.execute(
                    "SELECT process_name, ROUND(SUM(duration_seconds), 2) AS total_seconds, COUNT(*) AS window_count "
                    "FROM window_activity WHERE session_id = ? "
                    "GROUP BY process_name ORDER BY total_seconds DESC, process_name ASC",
                    (session_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT process_name, ROUND(SUM(duration_seconds), 2) AS total_seconds, COUNT(*) AS window_count "
                    "FROM window_activity GROUP BY process_name ORDER BY total_seconds DESC, process_name ASC"
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def record_process_launch(
        self,
        session_id: str,
        pid: int,
        process_name: str,
        exe_path: str | None = None,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        flagged, flag_reason = classify_process_familiarity(process_name, exe_path)

        def _pub(rowid: int | None) -> None:
            self.event_bus.publish(
                "away_timeline",
                {
                    "uid": f"proc:{rowid}",
                    "category": "processes",
                    "event_type": "process_launch",
                    "session_id": session_id,
                    "timestamp": ts,
                    "title": f"{process_name} (PID {pid})",
                    "detail": exe_path or process_name,
                    "meta": f"PID {pid}",
                    "flagged": flagged,
                    "flag_reason": flag_reason,
                },
            )

        self.enqueue_write(
            table="process_launches",
            sql=(
                "INSERT INTO process_launches (session_id, pid, process_name, exe_path, timestamp) "
                "VALUES (?, ?, ?, ?, ?)"
            ),
            params=(session_id, int(pid), process_name, exe_path, ts),
            full_sync=True,
            on_commit=_pub,
        )

    def query_process_launches(self, limit: int = 100, session_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            if session_id:
                rows = conn.execute(
                    "SELECT id, session_id, pid, process_name, exe_path, timestamp "
                    "FROM process_launches WHERE session_id = ? ORDER BY id DESC LIMIT ?",
                    (session_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, session_id, pid, process_name, exe_path, timestamp "
                    "FROM process_launches ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def record_volume_event(
        self,
        session_id: str,
        drive_name: str,
        event_type: str,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        flagged = event_type == "usb_inserted"
        flag_reason = "USB Inserted" if flagged else None

        def _pub(rowid: int | None) -> None:
            self.event_bus.publish(
                "away_timeline",
                {
                    "uid": f"vol:{rowid}",
                    "category": "usb",
                    "event_type": event_type,
                    "session_id": session_id,
                    "timestamp": ts,
                    "title": f"{event_type}: {drive_name}",
                    "detail": drive_name,
                    "meta": event_type,
                    "flagged": flagged,
                    "flag_reason": flag_reason,
                },
            )

        self.enqueue_write(
            table="volume_events",
            sql="INSERT INTO volume_events (session_id, drive_name, event_type, timestamp) VALUES (?, ?, ?, ?)",
            params=(session_id, drive_name, event_type, ts),
            full_sync=True,
            on_commit=_pub,
        )

    def query_volume_events(self, limit: int = 100, session_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            if session_id:
                rows = conn.execute(
                    "SELECT id, session_id, drive_name, event_type, timestamp "
                    "FROM volume_events WHERE session_id = ? ORDER BY id DESC LIMIT ?",
                    (session_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, session_id, drive_name, event_type, timestamp "
                    "FROM volume_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def record_away_file_event(
        self,
        session_id: str,
        path: str,
        event_type: str,
        size_bytes: int = 0,
        timestamp: str | None = None,
    ) -> None:
        ts = timestamp or utc_now_iso()
        sz = int(size_bytes)

        def _pub(rowid: int | None) -> None:
            self.event_bus.publish(
                "away_timeline",
                {
                    "uid": f"af:{rowid}",
                    "category": "files",
                    "event_type": event_type,
                    "session_id": session_id,
                    "timestamp": ts,
                    "title": path,
                    "detail": f"User folder {event_type}",
                    "meta": f"{sz} B",
                    "size_bytes": sz,
                    "flagged": True,
                    "flag_reason": "User Folder Change",
                },
            )

        self.enqueue_write(
            table="away_file_events",
            sql=(
                "INSERT INTO away_file_events (session_id, path, event_type, size_bytes, timestamp) "
                "VALUES (?, ?, ?, ?, ?)"
            ),
            params=(session_id, path, event_type, sz, ts),
            full_sync=True,
            on_commit=_pub,
        )

    def query_away_file_events(self, limit: int = 100, session_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            if session_id:
                rows = conn.execute(
                    "SELECT id, session_id, path, event_type, size_bytes, timestamp "
                    "FROM away_file_events WHERE session_id = ? ORDER BY id DESC LIMIT ?",
                    (session_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, session_id, path, event_type, size_bytes, timestamp "
                    "FROM away_file_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def query_away_session_counters(self, session_id: str | None = None) -> dict[str, int]:
        conn = self._connect_read()
        try:
            if session_id:
                w = conn.execute("SELECT COUNT(*) FROM window_activity WHERE session_id = ?", (session_id,)).fetchone()[0]
                p = conn.execute("SELECT COUNT(*) FROM process_launches WHERE session_id = ?", (session_id,)).fetchone()[0]
                v = conn.execute("SELECT COUNT(*) FROM volume_events WHERE session_id = ?", (session_id,)).fetchone()[0]
                f = conn.execute("SELECT COUNT(*) FROM away_file_events WHERE session_id = ?", (session_id,)).fetchone()[0]
            else:
                w = conn.execute("SELECT COUNT(*) FROM window_activity").fetchone()[0]
                p = conn.execute("SELECT COUNT(*) FROM process_launches").fetchone()[0]
                v = conn.execute("SELECT COUNT(*) FROM volume_events").fetchone()[0]
                f = conn.execute("SELECT COUNT(*) FROM away_file_events").fetchone()[0]
            return {"windows": int(w), "processes": int(p), "volumes": int(v), "files": int(f)}
        finally:
            conn.close()

    def _build_timeline_items_for_rows(
        self,
        events: list[dict[str, Any]],
        windows: list[dict[str, Any]],
        processes: list[dict[str, Any]],
        volumes: list[dict[str, Any]],
        files: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for e in events:
            cat, flagged, flag_reason = self._classify_away_event(e["event_type"], e.get("detail"))
            items.append(
                {
                    "uid": f"ev:{e['id']}",
                    "category": cat,
                    "event_type": e["event_type"],
                    "session_id": e["session_id"],
                    "timestamp": e["timestamp"],
                    "title": e["detail"] or e["event_type"],
                    "detail": e["detail"] or "",
                    "meta": e["event_type"],
                    "flagged": flagged,
                    "flag_reason": flag_reason,
                }
            )
        for w in windows:
            items.append(
                {
                    "uid": f"win:{w['activity_key']}",
                    "category": "windows",
                    "event_type": "window",
                    "session_id": w["session_id"],
                    "timestamp": w["started_at"],
                    "ended_at": w["ended_at"],
                    "title": f"{w['process_name']} — {w['window_title']}",
                    "detail": w["window_title"],
                    "meta": f"{float(w['duration_seconds']):.1f}s",
                    "duration_seconds": float(w["duration_seconds"]),
                    "process_name": w["process_name"],
                    "flagged": False,
                    "flag_reason": None,
                }
            )
        for p in processes:
            flagged, flag_reason = classify_process_familiarity(p["process_name"], p.get("exe_path"))
            items.append(
                {
                    "uid": f"proc:{p['id']}",
                    "category": "processes",
                    "event_type": "process_launch",
                    "session_id": p["session_id"],
                    "timestamp": p["timestamp"],
                    "title": f"{p['process_name']} (PID {p['pid']})",
                    "detail": p.get("exe_path") or p["process_name"],
                    "meta": f"PID {p['pid']}",
                    "flagged": flagged,
                    "flag_reason": flag_reason,
                }
            )
        for v in volumes:
            flagged = v["event_type"] == "usb_inserted"
            items.append(
                {
                    "uid": f"vol:{v['id']}",
                    "category": "usb",
                    "event_type": v["event_type"],
                    "session_id": v["session_id"],
                    "timestamp": v["timestamp"],
                    "title": f"{v['event_type']}: {v['drive_name']}",
                    "detail": v["drive_name"],
                    "meta": v["event_type"],
                    "flagged": flagged,
                    "flag_reason": "USB Inserted" if flagged else None,
                }
            )
        for f in files:
            items.append(
                {
                    "uid": f"af:{f['id']}",
                    "category": "files",
                    "event_type": f["event_type"],
                    "session_id": f["session_id"],
                    "timestamp": f["timestamp"],
                    "title": f["path"],
                    "detail": f"User folder {f['event_type']}",
                    "meta": f"{int(f['size_bytes'])} B",
                    "size_bytes": int(f["size_bytes"]),
                    "flagged": True,
                    "flag_reason": "User Folder Change",
                }
            )
        items.sort(key=lambda x: str(x["timestamp"]), reverse=True)
        return items

    def query_away_timeline(
        self,
        session_id: str | None = None,
        categories: set[str] | None = None,
        flagged_only: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        events = self.query_away_events(limit=1000, session_id=session_id)
        windows = self.query_window_activity(limit=1000, session_id=session_id)
        processes = self.query_process_launches(limit=1000, session_id=session_id)
        volumes = self.query_volume_events(limit=1000, session_id=session_id)
        files = self.query_away_file_events(limit=1000, session_id=session_id)

        all_items = self._build_timeline_items_for_rows(events, windows, processes, volumes, files)
        filtered = [
            it
            for it in all_items
            if (not categories or it["category"] in categories)
            and (not flagged_only or it["flagged"])
        ]
        total = len(filtered)
        page = filtered[offset : offset + limit]
        return {
            "items": page,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": (offset + len(page)) < total,
            "counters": self.query_away_session_counters(session_id=session_id),
        }

    def query_away_session_report(self, session_id: str) -> dict[str, Any]:
        events = self.query_away_events(limit=1000, session_id=session_id)
        windows = self.query_window_activity(limit=1000, session_id=session_id)
        app_usage = self.query_app_usage(session_id=session_id)
        processes = self.query_process_launches(limit=1000, session_id=session_id)
        volumes = self.query_volume_events(limit=1000, session_id=session_id)
        files = self.query_away_file_events(limit=1000, session_id=session_id)

        all_items = self._build_timeline_items_for_rows(events, windows, processes, volumes, files)
        arm_ev = next((e for e in reversed(events) if e["event_type"] == "arm"), None)
        disarm_ev = next((e for e in events if e["event_type"] == "disarm"), None)
        timestamps = [it["timestamp"] for it in all_items if it.get("timestamp")]
        armed_at = arm_ev["timestamp"] if arm_ev else (min(timestamps) if timestamps else None)
        disarmed_at = disarm_ev["timestamp"] if disarm_ev else (max(timestamps) if timestamps else None)

        duration_seconds = 0.0
        if armed_at and disarmed_at:
            try:
                t1 = datetime.fromisoformat(armed_at)
                t2 = datetime.fromisoformat(disarmed_at)
                duration_seconds = max(0.0, (t2 - t1).total_seconds())
            except Exception:
                duration_seconds = 0.0

        trigger_source = ""
        if arm_ev and arm_ev.get("detail"):
            detail = str(arm_ev["detail"])
            if "via " in detail:
                trigger_source = detail.split("via ", 1)[1].strip()
            else:
                trigger_source = detail

        lock_unlock_times = [
            {"event_type": e["event_type"], "timestamp": e["timestamp"], "detail": e.get("detail") or ""}
            for e in reversed(events)
            if e["event_type"] in ("arm", "lock", "unlock", "disarm")
        ]
        shutdown_boot_gaps = [
            {"event_type": e["event_type"], "timestamp": e["timestamp"], "detail": e.get("detail") or ""}
            for e in reversed(events)
            if e["event_type"] in ("unclean_shutdown", "clean_shutdown", "boot", "failed_logon")
        ]

        folder_map: dict[str, dict[str, Any]] = {}
        for f in files:
            raw_p = f["path"].split(" -> ")[-1]
            parent = os.path.dirname(raw_p) or raw_p
            entry = folder_map.setdefault(parent, {"folder": parent, "count": 0, "actions": []})
            entry["count"] += 1
            entry["actions"].append({"path": f["path"], "event_type": f["event_type"], "timestamp": f["timestamp"]})

        flagged_items = [it for it in all_items if it["flagged"]]

        return {
            "session_id": session_id,
            "armed_at": armed_at,
            "disarmed_at": disarmed_at,
            "duration_seconds": round(duration_seconds, 1),
            "trigger_source": trigger_source,
            "lock_unlock_times": lock_unlock_times,
            "top_apps": app_usage[:10],
            "usb_events": volumes,
            "file_changes_by_folder": sorted(folder_map.values(), key=lambda x: x["count"], reverse=True),
            "shutdown_boot_gaps": shutdown_boot_gaps,
            "flagged_items": flagged_items,
            "counters": {
                "windows": len(windows),
                "processes": len(processes),
                "volumes": len(volumes),
                "files": len(files),
                "flagged": len(flagged_items),
            },
        }

    def query_away_sessions(self, limit: int = 30) -> list[dict[str, Any]]:
        conn = self._connect_read()
        try:
            rows = conn.execute(
                """
                SELECT session_id, MIN(ts) AS started_at, MAX(ts) AS last_activity_at, COUNT(*) AS event_count
                FROM (
                    SELECT session_id, timestamp AS ts FROM away_events WHERE session_id != 'system'
                    UNION ALL
                    SELECT session_id, started_at AS ts FROM window_activity WHERE session_id != 'system'
                    UNION ALL
                    SELECT session_id, timestamp AS ts FROM process_launches WHERE session_id != 'system'
                    UNION ALL
                    SELECT session_id, timestamp AS ts FROM volume_events WHERE session_id != 'system'
                    UNION ALL
                    SELECT session_id, timestamp AS ts FROM away_file_events WHERE session_id != 'system'
                )
                GROUP BY session_id
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            sessions = []
            for r in rows:
                d = dict(r)
                sid = d["session_id"]
                arm_row = conn.execute(
                    "SELECT detail, timestamp FROM away_events WHERE session_id = ? AND event_type = 'arm' ORDER BY id ASC LIMIT 1",
                    (sid,),
                ).fetchone()
                disarm_row = conn.execute(
                    "SELECT timestamp FROM away_events WHERE session_id = ? AND event_type = 'disarm' ORDER BY id DESC LIMIT 1",
                    (sid,),
                ).fetchone()
                dur = 0.0
                if d["started_at"] and d["last_activity_at"]:
                    try:
                        t1 = datetime.fromisoformat(arm_row["timestamp"] if arm_row else d["started_at"])
                        t2 = datetime.fromisoformat(disarm_row["timestamp"] if disarm_row else d["last_activity_at"])
                        dur = max(0.0, (t2 - t1).total_seconds())
                    except Exception:
                        dur = 0.0
                trig = ""
                if arm_row and arm_row["detail"]:
                    det = str(arm_row["detail"])
                    trig = det.split("via ", 1)[1].strip() if "via " in det else det
                d["duration_seconds"] = round(dur, 1)
                d["trigger_source"] = trig
                d["disarmed_at"] = disarm_row["timestamp"] if disarm_row else None
                sessions.append(d)
            return sessions
        finally:
            conn.close()
