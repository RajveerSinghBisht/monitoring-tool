from __future__ import annotations

import http.cookiejar
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import uvicorn  # noqa: E402

from auth import AuthManager  # noqa: E402
from away_tracker import AwayTracker  # noqa: E402
from database import MonitorDatabase  # noqa: E402
from server import create_app  # noqa: E402
from storage_watcher import MB, StorageMonitor  # noqa: E402


class UiAndEnhancementsTests(unittest.TestCase):
    def test_01_filtering_export_app_usage_change_pin_and_stop(self) -> None:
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

            stop_called = threading.Event()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()

            app = create_app(
                db=db,
                monitor=monitor,
                auth=auth,
                away=away,
                allowed_host=f"127.0.0.1:{port}",
                on_shutdown_request=stop_called.set,
            )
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

                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

                # Setup PIN
                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/auth/setup",
                        data=b'{"pin": "1122"}',
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    ),
                    timeout=2.0,
                ):
                    pass

                # Seed events & away session data
                db.record_file_event(r"C:\Temp\installer.exe", r"C:\Temp", 15 * MB, "created", "Review / Safe to Clean")
                db.record_file_event(r"C:\Temp\archive.zip", r"C:\Temp", 30 * MB, "created", None)
                db.record_file_event(r"C:\Work\debug.log", r"C:\Work", 12 * MB, "modified", "Review / Safe to Clean")

                sid = away.arm(trigger="test")
                db.upsert_window_activity(f"{sid}:w1", sid, "Doc A", "code.exe", "2026-12-01T10:00:00+00:00", "2026-12-01T10:02:00+00:00", 120.0)
                db.upsert_window_activity(f"{sid}:w2", sid, "Doc B", "code.exe", "2026-12-01T10:02:00+00:00", "2026-12-01T10:03:00+00:00", 60.0)
                db.upsert_window_activity(f"{sid}:w3", sid, "Browser", "msedge.exe", "2026-12-01T10:03:00+00:00", "2026-12-01T10:03:30+00:00", 30.0)
                db.flush(timeout=3.0)

                # 1. Health includes snapshot_status, cleanable_summary, can_stop
                with opener.open(f"{base}/api/health", timeout=2.0) as resp:
                    health = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(health["can_stop"])
                    self.assertIn("snapshot_status", health)
                    self.assertEqual(health["cleanable_summary"]["count"], 2)
                    self.assertEqual(health["cleanable_summary"]["total_bytes"], 27 * MB)

                # 2. Events filtering + sorting
                with opener.open(f"{base}/api/events?ext=.exe&sort=size_desc", timeout=2.0) as resp:
                    ev_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(len(ev_res["events"]), 1)
                    self.assertIn("installer.exe", ev_res["events"][0]["path"])

                with opener.open(f"{base}/api/events?folder=C%3A%5CTemp&sort=size_desc", timeout=2.0) as resp:
                    ev_res = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(len(ev_res["events"]), 2)
                    self.assertEqual(ev_res["events"][0]["size_bytes"], 30 * MB)

                # 3. Away sessions & app usage grouping
                with opener.open(f"{base}/api/away/activity?session_id={sid}", timeout=2.0) as resp:
                    away_res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(any(s["session_id"] == sid for s in away_res["sessions"]))
                    usage = away_res["app_usage"]
                    self.assertEqual(usage[0]["process_name"], "code.exe")
                    self.assertEqual(usage[0]["total_seconds"], 180.0)

                # 4. CSV / JSON export
                with opener.open(f"{base}/api/export/events?format=csv", timeout=2.0) as resp:
                    csv_body = resp.read().decode("utf-8")
                    self.assertIn("installer.exe", csv_body)
                    self.assertIn("attachment", resp.headers.get("Content-Disposition", ""))

                with opener.open(f"{base}/api/export/away?format=json&session_id={sid}", timeout=2.0) as resp:
                    away_export = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(away_export["session_id"], sid)
                    self.assertEqual(len(away_export["windows"]), 3)

                # 5. Change PIN -> wrong current rejected, valid current updates
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(
                        urllib.request.Request(
                            f"{base}/api/auth/change-pin",
                            data=b'{"current_pin": "0000", "new_pin": "9988"}',
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        ),
                        timeout=2.0,
                    )
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/auth/change-pin",
                        data=b'{"current_pin": "1122", "new_pin": "9988"}',
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    ),
                    timeout=2.0,
                ) as resp:
                    self.assertEqual(json.loads(resp.read().decode("utf-8"))["status"], "pin_updated")

                # 6. Stop monitor requires valid new PIN
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    opener.open(
                        urllib.request.Request(
                            f"{base}/api/system/stop",
                            data=b'{"pin": "1122"}',
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        ),
                        timeout=2.0,
                    )
                self.assertEqual(ctx2.exception.code, 401)
                ctx2.exception.close()
                self.assertFalse(stop_called.is_set())

                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/system/stop",
                        data=b'{"pin": "9988"}',
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    ),
                    timeout=2.0,
                ) as resp:
                    self.assertEqual(json.loads(resp.read().decode("utf-8"))["status"], "stopping")

                self.assertTrue(stop_called.wait(timeout=2.0))
            finally:
                server.should_exit = True
                srv_thread.join(timeout=3.0)
                db.stop()

    def test_02_ui_themes_and_frosted_glass(self) -> None:
        html = (PROJECT_DIR / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn('[data-theme="dark"]', html)
        self.assertIn('[data-theme="light"]', html)
        self.assertIn("backdrop-filter", html)
        self.assertIn("Where your space goes", html)
        self.assertIn("Time by App", html)
        self.assertNotIn("https://cdn.", html)


if __name__ == "__main__":
    unittest.main()
