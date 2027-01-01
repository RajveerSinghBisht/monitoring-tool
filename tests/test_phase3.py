from __future__ import annotations

from datetime import datetime, timedelta, timezone
import http.cookiejar
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

import win32gui

PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import uvicorn  # noqa: E402

from auth import AuthManager  # noqa: E402
from away_tracker import (  # noqa: E402
    AwayTracker,
    WM_WTSSESSION_CHANGE,
    WTS_SESSION_LOCK,
    WTS_SESSION_UNLOCK,
    parse_hotkey,
)
from database import MonitorDatabase  # noqa: E402
from server import create_app  # noqa: E402
from storage_watcher import StorageMonitor  # noqa: E402


class Phase3AwayModeTests(unittest.TestCase):
    def test_01_hotkey_parser(self) -> None:
        mods, vk = parse_hotkey("Ctrl+Alt+Shift+L")
        self.assertEqual(vk, ord("L"))
        self.assertGreater(mods, 0)
        with self.assertRaises(ValueError):
            parse_hotkey("L")

    def test_02_persistence_across_restart_and_unclean_shutdown_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = MonitorDatabase(db_path=Path(tmp) / "monitor.db")
            db.start()
            try:
                auth = AuthManager(db=db)
                auth.setup_pin("2468")

                # Simulate prior stale heartbeat with clean_shutdown=false (power loss)
                stale_ts = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat(timespec="seconds")
                db.enqueue_write(
                    table="heartbeat",
                    sql="INSERT INTO heartbeat (timestamp, pid, status) VALUES (?, ?, ?);",
                    params=(stale_ts, 9999, "running"),
                    full_sync=False,
                )
                db.set_system_state("clean_shutdown", "false")
                db.flush(timeout=3.0)

                away1 = AwayTracker(
                    db=db,
                    auth=auth,
                    enable_win32_window=False,
                    enable_wmi_watcher=False,
                    user_watch_dirs=[],
                )
                away1.record_startup_lifecycle()

                events = db.query_away_events(limit=20)
                event_types = [e["event_type"] for e in events]
                self.assertIn("unclean_shutdown", event_types)
                self.assertIn("boot", event_types)
                unclean = next(e for e in events if e["event_type"] == "unclean_shutdown")
                self.assertIn(stale_ts, unclean["detail"])

                # Arm Away Mode and verify persistence across a fresh AwayTracker instance
                sid = away1.arm(trigger="manual")
                self.assertTrue(away1.is_armed())
                self.assertEqual(db.get_system_state("away_mode_active"), "true")
                self.assertEqual(db.get_system_state("current_session_id"), sid)

                away2 = AwayTracker(
                    db=db,
                    auth=auth,
                    enable_win32_window=False,
                    enable_wmi_watcher=False,
                    user_watch_dirs=[],
                )
                self.assertTrue(away2.is_armed())
                self.assertEqual(away2.get_status()["current_session_id"], sid)

                # Wrong PIN must NOT disarm
                ok, _, _ = away2.disarm("0000")
                self.assertFalse(ok)
                self.assertTrue(away2.is_armed())

                # Correct PIN disarms
                ok, _, _ = away2.disarm("2468")
                self.assertTrue(ok)
                self.assertFalse(away2.is_armed())
                self.assertEqual(db.get_system_state("away_mode_active"), "false")

                # Clean shutdown followed by startup must NOT log unclean_shutdown
                away2.record_clean_shutdown("WM_QUERYENDSESSION")
                away3 = AwayTracker(
                    db=db,
                    auth=auth,
                    enable_win32_window=False,
                    enable_wmi_watcher=False,
                    user_watch_dirs=[],
                )
                away3.record_startup_lifecycle()
                unclean_count = sum(1 for e in db.query_away_events(limit=50) if e["event_type"] == "unclean_shutdown")
                self.assertEqual(unclean_count, 1)
            finally:
                db.stop()

    def test_03_hidden_window_lock_unlock_window_merge_process_and_user_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as user_dir:
            db = MonitorDatabase(db_path=Path(tmp) / "monitor.db")
            db.start()
            auth = AuthManager(db=db)
            auth.setup_pin("7788")

            window_seq = [
                ("Notes - Editor", "notepad.exe"),
                ("Notes - Editor", "notepad.exe"),
                ("Terminal", "wt.exe"),
            ]
            seq_idx = {"i": 0}

            def fake_fg():
                idx = min(seq_idx["i"], len(window_seq) - 1)
                seq_idx["i"] += 1
                return window_seq[idx]

            away = AwayTracker(
                db=db,
                auth=auth,
                user_watch_dirs=[user_dir],
                enable_win32_window=True,
                enable_wmi_watcher=False,
                foreground_reader=fake_fg,
            )
            away.start()
            child_proc = None
            try:
                self.assertIsNotNone(away._hwnd, "Hidden Win32 window must be created")

                # Simulate Windows session lock via WM_WTSSESSION_CHANGE -> arms automatically
                win32gui.SendMessage(away._hwnd, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK, 0)
                time.sleep(0.2)
                self.assertTrue(away.is_armed())

                # Simulate Windows session unlock -> logs unlock, stays armed
                win32gui.SendMessage(away._hwnd, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK, 0)
                time.sleep(0.2)
                self.assertTrue(away.is_armed())

                ev_types = [e["event_type"] for e in db.query_away_events(limit=20)]
                self.assertIn("lock", ev_types)
                self.assertIn("unlock", ev_types)

                # Poll foreground windows (2 identical + 1 different) -> should merge into 2 rows
                away.poll_once()
                time.sleep(0.35)
                away.poll_once()
                away.poll_once()

                # Launch a real short-lived subprocess and poll once to confirm psutil process detection
                child_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1.5)"])
                away.poll_once()

                # Create, modify, rename, delete tiny file (< 100 bytes) in watched user folder
                time.sleep(0.4)
                tiny = Path(user_dir) / "secret_note.txt"
                tiny.write_text("hi", encoding="utf-8")
                time.sleep(0.15)
                tiny.write_text("hi there!", encoding="utf-8")
                time.sleep(0.15)
                renamed = Path(user_dir) / "renamed_note.txt"
                tiny.rename(renamed)
                time.sleep(0.15)
                renamed.unlink()
                time.sleep(0.6)

                db.flush(timeout=4.0)

                windows = db.query_window_activity(limit=20)
                self.assertEqual(len(windows), 2, f"Expected 2 merged window rows, got {windows}")
                editor_row = next(w for w in windows if w["process_name"] == "notepad.exe")
                self.assertGreaterEqual(editor_row["duration_seconds"], 0.25)

                procs = db.query_process_launches(limit=50)
                self.assertTrue(
                    any(p["pid"] == child_proc.pid for p in procs),
                    f"Expected child pid {child_proc.pid} in process_launches: {procs}",
                )

                away_files = db.query_away_file_events(limit=50)
                file_events = {f["event_type"] for f in away_files}
                self.assertTrue(
                    {"created", "renamed", "deleted"}.issubset(file_events),
                    f"Expected created/renamed/deleted in user folder events, got {away_files}",
                )
            finally:
                if child_proc is not None:
                    try:
                        child_proc.wait(timeout=3.0)
                    except Exception:
                        child_proc.kill()
                away.stop()
                db.stop()

    def test_04_away_http_endpoints_and_pin_disarm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = MonitorDatabase(db_path=Path(tmp) / "monitor.db")
            db.start()
            auth = AuthManager(db=db)
            monitor = StorageMonitor(db=db, watch_roots=[tmp], enable_initial_snapshot=False)
            away = AwayTracker(
                db=db,
                auth=auth,
                enable_win32_window=False,
                enable_wmi_watcher=False,
                user_watch_dirs=[],
            )
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()

            app = create_app(db=db, monitor=monitor, auth=auth, away=away, allowed_host=f"127.0.0.1:{port}")
            config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False)
            server = uvicorn.Server(config)
            srv_thread = threading.Thread(target=server.run, daemon=True)
            srv_thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                for _ in range(30):
                    try:
                        with urllib.request.urlopen(f"{base}/api/auth/status", timeout=1.0):
                            break
                    except Exception:
                        time.sleep(0.1)

                # Unauthenticated away endpoints must return 401
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/api/away/status", timeout=2.0)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/auth/setup",
                        data=b'{"pin": "1357"}',
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    ),
                    timeout=2.0,
                ):
                    pass

                # Arm via dashboard API
                with opener.open(
                    urllib.request.Request(f"{base}/api/away/arm", data=b"", method="POST"),
                    timeout=2.0,
                ) as resp:
                    st = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(st["armed"])

                # Wrong PIN disarm -> 401 and stays armed
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    opener.open(
                        urllib.request.Request(
                            f"{base}/api/away/disarm",
                            data=b'{"pin": "9999"}',
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        ),
                        timeout=2.0,
                    )
                self.assertEqual(ctx2.exception.code, 401)
                ctx2.exception.close()
                self.assertTrue(away.is_armed())

                # Correct PIN disarm -> 200 and disarms
                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/away/disarm",
                        data=b'{"pin": "1357"}',
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    ),
                    timeout=2.0,
                ) as resp:
                    out = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(out["away"]["armed"])
            finally:
                server.should_exit = True
                srv_thread.join(timeout=3.0)
                db.stop()


if __name__ == "__main__":
    unittest.main()
