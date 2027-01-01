from __future__ import annotations

import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import threading
import time
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple
import uuid

import psutil
import pythoncom
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
import win32api
import win32con
import win32evtlog
import win32gui
import win32process


def is_user_admin() -> bool:
    """Return True if the current process is running with Administrator elevation."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

from auth import AuthManager
from database import APP_DIR, MonitorDatabase, utc_now_iso

logger = logging.getLogger("win11_monitor.away")

WM_WTSSESSION_CHANGE = 0x02B1
WTS_SESSION_LOCK = 0x7
WTS_SESSION_UNLOCK = 0x8
NOTIFY_FOR_THIS_SESSION = 0
MOD_NOREPEAT = 0x4000
HOTKEY_ID = 1001
WM_APP_RELOAD_HOTKEY = win32con.WM_APP + 1

VOLUME_EVENT_NAMES = {
    1: "config_changed",
    2: "usb_inserted",
    3: "usb_removed",
    4: "docking",
}

KNOWN_FOLDER_GUIDS = (
    ("Desktop", "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}"),
    ("Documents", "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}"),
    ("Downloads", "{374DE290-123F-4565-9164-39C4925E467B}"),
    ("Pictures", "{33E28130-4E1E-4676-835A-98395C3BC3BB}"),
)


def resolve_user_watch_dirs() -> List[Path]:
    """
    Resolves Windows Known Folders (Desktop, Documents, Downloads, Pictures) via
    SHGetKnownFolderPath with fallback to Path.home() / <name>.
    """
    resolved: List[Path] = []
    seen: Set[str] = set()

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    ole32 = ctypes.windll.ole32
    shell32 = ctypes.windll.shell32

    for name, guid_str in KNOWN_FOLDER_GUIDS:
        candidate: Optional[Path] = None
        try:
            guid = GUID()
            ole32.IIDFromString(ctypes.c_wchar_p(guid_str), ctypes.byref(guid))
            ptr = ctypes.c_wchar_p()
            hr = shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(ptr))
            if hr == 0 and ptr.value:
                candidate = Path(ptr.value)
                ole32.CoTaskMemFree(ptr)
        except Exception:
            candidate = None

        if candidate is None or not candidate.exists():
            fallback = Path.home() / name
            if fallback.exists():
                candidate = fallback

        if candidate is not None and candidate.exists():
            norm = os.path.normcase(os.path.normpath(str(candidate)))
            if norm not in seen:
                seen.add(norm)
                resolved.append(candidate)

    return resolved


def parse_hotkey(hotkey_str: str) -> Tuple[int, int]:
    """
    Parses a hotkey string such as 'Ctrl+Alt+Shift+L' into (win32_modifiers, vk_code).
    """
    parts = [p.strip().lower() for p in hotkey_str.split("+") if p.strip()]
    if len(parts) < 2:
        raise ValueError("Hotkey must include at least one modifier and a key (e.g. Ctrl+Alt+Shift+L).")

    modifiers = MOD_NOREPEAT
    key_token: Optional[str] = None
    for part in parts:
        if part in ("ctrl", "control"):
            modifiers |= win32con.MOD_CONTROL
        elif part == "alt":
            modifiers |= win32con.MOD_ALT
        elif part == "shift":
            modifiers |= win32con.MOD_SHIFT
        elif part in ("win", "super"):
            modifiers |= win32con.MOD_WIN
        else:
            if key_token is not None:
                raise ValueError(f"Multiple primary keys in hotkey: '{hotkey_str}'")
            key_token = part

    if not key_token:
        raise ValueError(f"Missing primary key in hotkey: '{hotkey_str}'")

    if len(key_token) == 1 and key_token.isalnum():
        vk = ord(key_token.upper())
    elif key_token.startswith("f") and key_token[1:].isdigit():
        fn = int(key_token[1:])
        if 1 <= fn <= 12:
            vk = win32con.VK_F1 + (fn - 1)
        else:
            raise ValueError(f"Unsupported function key '{key_token}'")
    else:
        raise ValueError(f"Unsupported hotkey key '{key_token}'")

    return modifiers, vk


def _safe_foreground_window() -> Tuple[str, str]:
    try:
        hwnd = win32gui.GetForegroundWindow()
        if not hwnd:
            return "(Desktop / Lock Screen)", "idle"
        title = win32gui.GetWindowText(hwnd).strip() or "(Untitled Window)"
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        if not pid:
            return title, "unknown"
        try:
            proc_name = psutil.Process(pid).name() or "unknown"
        except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
            proc_name = "unknown"
        return title, proc_name
    except Exception:
        return "(Unavailable)", "unknown"


class _AwayFolderHandler(FileSystemEventHandler):
    def __init__(self, tracker: "AwayTracker") -> None:
        super().__init__()
        self._tracker = tracker

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._tracker.handle_user_file_event(str(event.src_path), "created")

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._tracker.handle_user_file_event(str(event.src_path), "modified")

    def on_deleted(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._tracker.handle_user_file_event(str(event.src_path), "deleted")

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            dest = getattr(event, "dest_path", None)
            src = str(event.src_path)
            path_desc = f"{src} -> {dest}" if dest else src
            self._tracker.handle_user_file_event(path_desc, "renamed", stat_path=str(dest or src))


class AwayTracker:
    """
    Phase 3 Away Mode controller:
    - Hidden Win32 window listening for WTS_SESSION_LOCK / UNLOCK, RegisterHotKey,
      and WM_QUERYENDSESSION / WM_ENDSESSION.
    - Persists away_mode_active and current_session_id in system_state (FULL sync).
    - Polls foreground window (merging consecutive identical windows) & new processes
      via psutil every 2s (no UAC elevation required).
    - Monitors USB/volume changes via WMI Win32_VolumeChangeEvent (CoInitialize per thread).
    - Logs all file create/modify/rename/delete regardless of size in Desktop, Documents,
      Downloads, and Pictures while armed.
    """

    def __init__(
        self,
        db: MonitorDatabase,
        auth: AuthManager,
        get_hotkey: Optional[Callable[[], str]] = None,
        is_excluded_fn: Optional[Callable[[str], bool]] = None,
        user_watch_dirs: Optional[Sequence[Path | str]] = None,
        enable_win32_window: bool = True,
        enable_wmi_watcher: bool = True,
        foreground_reader: Optional[Callable[[], Tuple[str, str]]] = None,
    ) -> None:
        self.db = db
        self.auth = auth
        self._get_hotkey = get_hotkey or (lambda: "Ctrl+Alt+Shift+L")
        self._is_excluded_fn = is_excluded_fn
        self._user_watch_dirs = (
            [Path(p) for p in user_watch_dirs]
            if user_watch_dirs is not None
            else resolve_user_watch_dirs()
        )
        self._enable_win32_window = enable_win32_window
        self._enable_wmi_watcher = enable_wmi_watcher
        self._foreground_reader = foreground_reader or _safe_foreground_window

        self._lock = threading.RLock()
        self._stop_event = threading.Event()

        # Mandatory exclusions for user folder watcher
        db_paths = {os.path.normcase(os.path.normpath(str(p))) for p in self.db.get_excluded_db_paths()}
        self._mandatory_dirs = {os.path.normcase(os.path.normpath(str(APP_DIR))), *db_paths}

        # Restore persisted armed state across restarts
        persisted_active = (self.db.get_system_state("away_mode_active", "false") or "false").lower() == "true"
        persisted_sid = self.db.get_system_state("current_session_id", "") or ""
        if persisted_active and not persisted_sid:
            persisted_sid = self._new_session_id()
            self.db.set_system_state("current_session_id", persisted_sid)
            self.db.flush(timeout=3.0)

        self._armed = persisted_active
        self._session_id = persisted_sid
        self._armed_at = self.db.get_system_state("away_armed_at", "") or ""
        self._trigger_source = self.db.get_system_state("away_trigger_source", "") or ""
        self._seen_4625_records: Set[int] = set()
        self._4625_seeded = False

        # Active merged foreground window state
        self._active_win_key: Optional[str] = None
        self._active_win_title: Optional[str] = None
        self._active_win_proc: Optional[str] = None
        self._active_win_started_iso: Optional[str] = None
        self._active_win_started_mono: float = 0.0

        # Snapshot of known PIDs + create_time for 2s process polling
        self._known_pids: Set[Tuple[int, float]] = set()
        if self._armed:
            self._snapshot_existing_processes()

        # Threads & handles
        self._hwnd: Optional[int] = None
        self._window_ready = threading.Event()
        self._window_thread: Optional[threading.Thread] = None
        self._poll_thread: Optional[threading.Thread] = None
        self._wmi_thread: Optional[threading.Thread] = None
        self._folder_observers: List[Observer] = []
        self._started = False

    @staticmethod
    def _new_session_id() -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        return f"away-{stamp}-{uuid.uuid4().hex[:6]}"

    def is_armed(self) -> bool:
        with self._lock:
            return self._armed

    def get_status(self) -> Dict[str, object]:
        with self._lock:
            sid = self._session_id
            counters = self.db.query_away_session_counters(session_id=sid or None)
            return {
                "armed": self._armed,
                "current_session_id": sid,
                "armed_at": self._armed_at,
                "trigger_source": self._trigger_source,
                "hotkey": self._get_hotkey(),
                "is_admin": is_user_admin(),
                "monitor_failed_logons": bool(self.db.get_settings().get("monitor_failed_logons", False)),
                "counters": counters,
                "process_monitor_method": "psutil 2-second polling (no elevation required)",
                "watched_user_folders": [str(p) for p in self._user_watch_dirs],
            }

    def record_startup_lifecycle(self, stale_threshold_seconds: float = 15.0) -> None:
        """
        Detects unclean shutdown / power loss if a prior heartbeat exists without a
        clean_shutdown flag (or stale heartbeat), then marks clean_shutdown=false and logs boot.
        """
        last_hb = self.db.query_latest_heartbeat()
        clean_flag = (self.db.get_system_state("clean_shutdown") or "").lower()
        sid = self._session_id or "system"

        if last_hb is not None and clean_flag != "true":
            is_stale = True
            try:
                hb_dt = datetime.fromisoformat(last_hb["timestamp"])
                age = (datetime.now(timezone.utc) - hb_dt).total_seconds()
                is_stale = age >= stale_threshold_seconds or clean_flag == "false"
            except Exception:
                is_stale = True

            if is_stale:
                self.db.record_away_event(
                    session_id=sid,
                    event_type="unclean_shutdown",
                    detail=f"Unclean shutdown or power loss (last heartbeat: {last_hb['timestamp']}, pid={last_hb['pid']})",
                )

        self.db.set_system_state("clean_shutdown", "false")
        self.db.record_away_event(
            session_id=sid,
            event_type="boot",
            detail=f"Monitor started (pid={os.getpid()}, away_mode_active={self.is_armed()})",
        )
        self.db.flush(timeout=5.0)

    def record_clean_shutdown(self, reason: str = "daemon_exit") -> None:
        with self._lock:
            sid = self._session_id or "system"
            self._flush_active_window_locked()
        self.db.set_system_state("clean_shutdown", "true")
        self.db.record_away_event(
            session_id=sid,
            event_type="clean_shutdown",
            detail=reason,
        )
        self.db.flush(timeout=3.0)

    def arm(self, trigger: str = "manual") -> str:
        with self._lock:
            if self._armed and self._session_id:
                self.db.record_away_event(
                    session_id=self._session_id,
                    event_type="arm_reaffirmed",
                    detail=f"Trigger: {trigger}",
                )
                self.db.flush(timeout=2.0)
                return self._session_id

            session_id = self._new_session_id()
            now_iso = utc_now_iso()
            self._armed = True
            self._session_id = session_id
            self._armed_at = now_iso
            self._trigger_source = trigger
            self._active_win_key = None
            self._active_win_title = None
            self._active_win_proc = None
            self._4625_seeded = False
            self._snapshot_existing_processes()

            self.db.set_system_state("away_mode_active", "true")
            self.db.set_system_state("current_session_id", session_id)
            self.db.set_system_state("away_armed_at", now_iso)
            self.db.set_system_state("away_trigger_source", trigger)
            self.db.record_away_event(
                session_id=session_id,
                event_type="arm",
                detail=f"Away Mode armed via {trigger}",
                timestamp=now_iso,
            )
            self.db.flush(timeout=3.0)
            self.db.event_bus.publish("away_status", self.get_status())
            logger.info("Away Mode ARMED (session_id=%s, trigger=%s)", session_id, trigger)
            return session_id

    def disarm(self, pin: str) -> Tuple[bool, int, int]:
        """
        Disarms Away Mode ONLY after verifying the PIN via AuthManager.
        Returns (ok, retry_after_seconds, failed_attempts).
        """
        if not self.auth.is_pin_configured():
            raise RuntimeError("PIN is not configured.")

        ok, retry_after, failed_attempts = self.auth.verify_pin_with_lockout(pin)
        if not ok:
            return False, retry_after, failed_attempts

        with self._lock:
            sid = self._session_id or "system"
            self._flush_active_window_locked()
            self._active_win_key = None
            self._active_win_title = None
            self._active_win_proc = None
            self._armed = False

            self.db.set_system_state("away_mode_active", "false")
            self.db.record_away_event(
                session_id=sid,
                event_type="disarm",
                detail="Disarmed via PIN verification on dashboard",
            )
            self.db.flush(timeout=3.0)
            self.db.event_bus.publish("away_status", self.get_status())
            logger.info("Away Mode DISARMED (session_id=%s)", sid)
        return True, 0, 0

    def reload_hotkey(self) -> None:
        if self._hwnd:
            try:
                win32gui.PostMessage(self._hwnd, WM_APP_RELOAD_HOTKEY, 0, 0)
            except Exception as exc:
                logger.warning("Failed to post hotkey reload message: %s", exc)

    def start(self) -> None:
        if self._started:
            return
        self._stop_event.clear()

        if self._enable_win32_window:
            self._window_ready.clear()
            self._window_thread = threading.Thread(
                target=self._window_loop,
                name="away-win32-pump",
                daemon=True,
            )
            self._window_thread.start()
            self._window_ready.wait(timeout=3.0)

        self._poll_thread = threading.Thread(
            target=self._poll_loop,
            name="away-poll",
            daemon=True,
        )
        self._poll_thread.start()

        if self._enable_wmi_watcher:
            self._wmi_thread = threading.Thread(
                target=self._wmi_volume_loop,
                name="away-wmi-usb",
                daemon=True,
            )
            self._wmi_thread.start()

        self._folder_observers = []
        for folder in self._user_watch_dirs:
            if not folder.exists():
                continue
            try:
                # Verify directory readability before starting a watchdog emitter
                with os.scandir(folder):
                    pass
                obs = Observer()
                obs.schedule(_AwayFolderHandler(self), str(folder), recursive=True)
                obs.start()
                self._folder_observers.append(obs)
                logger.info("Away user-folder watch armed on: %s", folder)
            except (PermissionError, OSError) as exc:
                logger.warning("Could not watch user folder %s: %s", folder, exc)
            except Exception as exc:
                logger.warning("Away folder observer failed for %s: %s", folder, exc)

        self._started = True

    def stop(self, timeout: float = 5.0) -> None:
        if not self._started:
            return
        self._stop_event.set()

        if self._hwnd:
            try:
                win32gui.PostMessage(self._hwnd, win32con.WM_CLOSE, 0, 0)
            except Exception:
                pass

        for obs in self._folder_observers:
            try:
                obs.stop()
                obs.join(timeout=timeout)
            except Exception:
                pass
        self._folder_observers.clear()

        for th in (self._poll_thread, self._wmi_thread, self._window_thread):
            if th and th.is_alive():
                th.join(timeout=timeout)

        with self._lock:
            self._flush_active_window_locked()

        self._started = False

    # -------- User folder events (Desktop, Documents, Downloads, Pictures) --------

    def _is_path_blocked(self, raw_path: str) -> bool:
        norm = os.path.normcase(os.path.normpath(raw_path))
        for m in self._mandatory_dirs:
            if norm == m or norm.startswith(m + os.sep):
                return True
        if self._is_excluded_fn and self._is_excluded_fn(raw_path):
            # Only block mandatory/temp-noise if excluded, EXCEPT allow everything inside user watch dirs unless mandatory
            pass
        return False

    def handle_user_file_event(
        self,
        path_display: str,
        event_type: str,
        stat_path: Optional[str] = None,
    ) -> None:
        with self._lock:
            if not self._armed:
                return
            session_id = self._session_id

        target_for_stat = stat_path or path_display
        if self._is_path_blocked(target_for_stat):
            return

        size_bytes = 0
        if event_type != "deleted":
            try:
                st = os.stat(target_for_stat)
                size_bytes = int(st.st_size)
            except (FileNotFoundError, PermissionError, OSError):
                size_bytes = 0

        self.db.record_away_file_event(
            session_id=session_id,
            path=path_display,
            event_type=event_type,
            size_bytes=size_bytes,
        )

    # -------- 2-second Foreground Window + Process Launch Polling --------

    def _snapshot_existing_processes(self) -> None:
        pids: Set[Tuple[int, float]] = set()
        for proc in psutil.process_iter(["pid", "create_time"]):
            try:
                pids.add((int(proc.info["pid"]), float(proc.info["create_time"] or 0.0)))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        self._known_pids = pids

    def _flush_active_window_locked(self) -> None:
        if self._active_win_key and self._session_id and self._active_win_title and self._active_win_proc:
            duration = max(0.0, time.monotonic() - self._active_win_started_mono)
            self.db.upsert_window_activity(
                activity_key=self._active_win_key,
                session_id=self._session_id,
                window_title=self._active_win_title,
                process_name=self._active_win_proc,
                started_at=self._active_win_started_iso or utc_now_iso(),
                ended_at=utc_now_iso(),
                duration_seconds=duration,
            )

    def poll_once(self) -> None:
        with self._lock:
            if not self._armed or not self._session_id:
                return
            session_id = self._session_id

        # 1. Foreground window polling + consecutive identical window merge
        title, proc_name = self._foreground_reader()
        now_mono = time.monotonic()
        now_iso = utc_now_iso()

        with self._lock:
            if not self._armed:
                return
            if self._active_win_title == title and self._active_win_proc == proc_name and self._active_win_key:
                duration = max(0.0, now_mono - self._active_win_started_mono)
                self.db.upsert_window_activity(
                    activity_key=self._active_win_key,
                    session_id=session_id,
                    window_title=title,
                    process_name=proc_name,
                    started_at=self._active_win_started_iso or now_iso,
                    ended_at=now_iso,
                    duration_seconds=duration,
                )
            else:
                self._flush_active_window_locked()
                self._active_win_key = f"{session_id}:{uuid.uuid4().hex[:10]}"
                self._active_win_title = title
                self._active_win_proc = proc_name
                self._active_win_started_iso = now_iso
                self._active_win_started_mono = now_mono
                self.db.upsert_window_activity(
                    activity_key=self._active_win_key,
                    session_id=session_id,
                    window_title=title,
                    process_name=proc_name,
                    started_at=now_iso,
                    ended_at=now_iso,
                    duration_seconds=0.0,
                )

        # 2. Newly launched process polling via psutil
        current_set: Set[Tuple[int, float]] = set()
        new_launches: List[Tuple[int, str, Optional[str]]] = []
        for proc in psutil.process_iter(["pid", "name", "exe", "create_time"]):
            try:
                pid = int(proc.info["pid"])
                ctime = float(proc.info["create_time"] or 0.0)
                key = (pid, ctime)
                current_set.add(key)
                if key not in self._known_pids:
                    pname = proc.info.get("name") or "unknown"
                    pexe = proc.info.get("exe")
                    new_launches.append((pid, pname, pexe))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        with self._lock:
            self._known_pids = current_set

        for pid, pname, pexe in new_launches:
            self.db.record_process_launch(
                session_id=session_id,
                pid=pid,
                process_name=pname,
                exe_path=pexe,
            )

        # 3. Optional, admin-only Security Event 4625 (failed logon attempts)
        if bool(self.db.get_settings().get("monitor_failed_logons", False)) and is_user_admin():
            self._poll_failed_logons_4625(session_id)

        self.db.event_bus.publish("away_status", self.get_status())

    def _poll_failed_logons_4625(self, session_id: str) -> None:
        """Query Windows Security Event Log for Event ID 4625 when enabled & elevated."""
        try:
            q_handle = win32evtlog.EvtQuery(
                "Security",
                win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                "*[System[(EventID=4625)]]",
            )
            events = win32evtlog.EvtNext(q_handle, 20)
            parsed: List[Tuple[int, str]] = []
            for ev in events:
                xml_str = win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml)
                import xml.etree.ElementTree as ET
                root = ET.fromstring(xml_str)
                ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
                rec_el = root.find(".//e:EventRecordID", ns)
                rec_id = int(rec_el.text) if rec_el is not None and rec_el.text else 0
                user_el = root.find(".//e:Data[@Name='TargetUserName']", ns)
                ip_el = root.find(".//e:Data[@Name='IpAddress']", ns)
                target_user = (user_el.text if user_el is not None and user_el.text else "unknown")
                src_ip = (ip_el.text if ip_el is not None and ip_el.text else "local")
                parsed.append((rec_id, f"Failed logon attempt (4625): user={target_user}, source={src_ip}"))

            if not self._4625_seeded:
                for rec_id, _ in parsed:
                    self._seen_4625_records.add(rec_id)
                self._4625_seeded = True
                return

            for rec_id, msg in reversed(parsed):
                if rec_id and rec_id not in self._seen_4625_records:
                    if len(self._seen_4625_records) > 2000:
                        self._seen_4625_records.clear()
                    self._seen_4625_records.add(rec_id)
                    self.db.record_away_event(
                        session_id=session_id,
                        event_type="failed_logon",
                        detail=msg,
                    )
        except Exception as exc:
            logger.debug("Security event 4625 poll skipped: %s", exc)

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                if self.is_armed():
                    self.poll_once()
            except Exception as exc:
                logger.debug("Away poll iteration error: %s", exc)
            self._stop_event.wait(2.0)

    # -------- WMI Win32_VolumeChangeEvent USB / Volume Watcher --------

    def _wmi_volume_loop(self) -> None:
        import gc

        pythoncom.CoInitialize()
        c = None
        watcher = None
        ev = None
        try:
            try:
                import wmi  # Lazy import after CoInitialize per thread
                c = wmi.WMI()
                watcher = c.Win32_VolumeChangeEvent.watch_for()
            except Exception as exc:
                logger.warning("WMI Win32_VolumeChangeEvent watcher unavailable: %s", exc)
                return

            logger.info("WMI Win32_VolumeChangeEvent watcher active")
            while not self._stop_event.is_set():
                try:
                    ev = watcher(timeout_ms=1000)
                except Exception as exc:
                    if exc.__class__.__name__ == "x_wmi_timed_out":
                        continue
                    logger.debug("WMI volume poll error: %s", exc)
                    self._stop_event.wait(1.0)
                    continue

                if not self.is_armed():
                    ev = None
                    continue
                with self._lock:
                    sid = self._session_id
                drive_name = str(getattr(ev, "DriveName", "") or "unknown")
                ev_code = int(getattr(ev, "EventType", 0) or 0)
                ev = None
                ev_label = VOLUME_EVENT_NAMES.get(ev_code, f"volume_event_{ev_code}")
                self.db.record_volume_event(
                    session_id=sid,
                    drive_name=drive_name,
                    event_type=ev_label,
                )
        finally:
            ev = None
            watcher = None
            c = None
            gc.collect()
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass

    # -------- Hidden Win32 Window & Message Pump --------

    def _register_active_hotkey(self, hwnd: int) -> None:
        try:
            ctypes.windll.user32.UnregisterHotKey(hwnd, HOTKEY_ID)
        except Exception:
            pass
        hk_str = self._get_hotkey()
        try:
            mods, vk = parse_hotkey(hk_str)
        except ValueError as exc:
            logger.warning("Invalid hotkey '%s' (%s); falling back to Ctrl+Alt+Shift+L", hk_str, exc)
            mods, vk = parse_hotkey("Ctrl+Alt+Shift+L")

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        ok = user32.RegisterHotKey(hwnd, HOTKEY_ID, mods, vk)
        if not ok:
            logger.warning("RegisterHotKey failed for '%s' (err=%d)", hk_str, ctypes.get_last_error())
        else:
            logger.info("Registered global Away Mode hotkey: %s", hk_str)

    def _window_loop(self) -> None:
        class_name = f"Win11MonitorAwayWindow_{id(self)}"
        hinst = win32api.GetModuleHandle(None)

        def wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            if msg == WM_WTSSESSION_CHANGE:
                if wparam == WTS_SESSION_LOCK:
                    sid = self.arm(trigger="WTS_SESSION_LOCK")
                    self.db.record_away_event(
                        session_id=sid,
                        event_type="lock",
                        detail="Windows session locked (WTS_SESSION_LOCK)",
                    )
                    self.db.flush(timeout=2.0)
                elif wparam == WTS_SESSION_UNLOCK:
                    sid = self._session_id or "system"
                    self.db.record_away_event(
                        session_id=sid,
                        event_type="unlock",
                        detail="Windows session unlocked (Away Mode stays armed until PIN disarm)",
                    )
                    self.db.flush(timeout=2.0)
                return 0

            if msg == win32con.WM_HOTKEY and wparam == HOTKEY_ID:
                self.arm(trigger=f"hotkey:{self._get_hotkey()}")
                return 0

            if msg == WM_APP_RELOAD_HOTKEY:
                self._register_active_hotkey(hwnd)
                return 0

            if msg == win32con.WM_QUERYENDSESSION:
                self.record_clean_shutdown("WM_QUERYENDSESSION")
                return 1

            if msg == win32con.WM_ENDSESSION:
                if wparam:
                    self.record_clean_shutdown("WM_ENDSESSION")
                return 0

            if msg == win32con.WM_CLOSE:
                win32gui.DestroyWindow(hwnd)
                return 0

            if msg == win32con.WM_DESTROY:
                win32gui.PostQuitMessage(0)
                return 0

            return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

        wc = win32gui.WNDCLASS()
        wc.hInstance = hinst
        wc.lpszClassName = class_name
        wc.lpfnWndProc = wnd_proc

        atom = None
        hwnd = None
        try:
            atom = win32gui.RegisterClass(wc)
            hwnd = win32gui.CreateWindow(
                atom,
                class_name,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                hinst,
                None,
            )
            self._hwnd = hwnd
            ctypes.windll.wtsapi32.WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION)
            self._register_active_hotkey(hwnd)
            self._window_ready.set()
            win32gui.PumpMessages()
        except Exception as exc:
            logger.error("Hidden Win32 message pump error: %s", exc)
            self._window_ready.set()
        finally:
            if hwnd:
                try:
                    ctypes.windll.user32.UnregisterHotKey(hwnd, HOTKEY_ID)
                except Exception:
                    pass
                try:
                    ctypes.windll.wtsapi32.WTSUnRegisterSessionNotification(hwnd)
                except Exception:
                    pass
            if atom:
                try:
                    win32gui.UnregisterClass(atom, hinst)
                except Exception:
                    pass
            self._hwnd = None
