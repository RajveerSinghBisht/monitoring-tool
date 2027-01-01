from __future__ import annotations

import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import uvicorn  # noqa: E402

from daemon import configure_logging  # noqa: E402
from database import APP_DIR, MonitorDatabase  # noqa: E402
from server import create_app  # noqa: E402
from storage_watcher import MB, StorageMonitor  # noqa: E402


class Phase1VerificationTests(unittest.TestCase):
    def test_01_db_wal_mode_self_exclusion_and_retention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "monitor.db"
            db = MonitorDatabase(db_path=db_path)
            db.start()
            try:
                self.assertEqual(db.get_wal_mode().lower(), "wal")
                db.record_heartbeat("running")
                db.set_system_state("test_key", "test_val")
                self.assertTrue(db.flush(timeout=5.0))
                self.assertEqual(db.get_system_state("test_key"), "test_val")
                hb = db.query_latest_heartbeat()
                self.assertIsNotNone(hb)
                self.assertEqual(hb["status"], "running")

                monitor = StorageMonitor(
                    db=db,
                    watch_roots=[tmp],
                    debounce_seconds=3.0,
                    enable_initial_snapshot=False,
                )
                self.assertTrue(monitor.is_excluded(str(APP_DIR / "daemon.py")))
                self.assertTrue(monitor.is_excluded(str(db_path)))
                self.assertTrue(monitor.is_excluded(f"{db_path}-wal"))
                self.assertTrue(monitor.is_excluded(f"{db_path}-shm"))
                self.assertTrue(monitor.is_excluded(r"C:\Windows\WinSxS\x86_test\a.dll"))
                self.assertTrue(monitor.is_excluded(r"C:\$Recycle.Bin\S-1-5-21\file.dat"))
            finally:
                db.stop()

    def test_02_debounce_12mb_and_folder_growth_20x1mb(self) -> None:
        with tempfile.TemporaryDirectory() as watch_dir, tempfile.TemporaryDirectory() as db_dir:
            db = MonitorDatabase(db_path=Path(db_dir) / "monitor.db")
            db.start()
            monitor = StorageMonitor(
                db=db,
                watch_roots=[watch_dir],
                debounce_seconds=3.0,
                snapshot_drive="C:\\",
                enable_initial_snapshot=False,
            )
            monitor.start()
            try:
                # Allow watchdog ReadDirectoryChangesW handle to settle
                time.sleep(0.6)

                # A) Create a 12 MB file in chunks starting at 0 bytes -> must log ONCE after 3s debounce, never size 0
                big_file = Path(watch_dir) / "big_artifact.tmp"
                with open(big_file, "wb") as f:
                    f.flush()
                    time.sleep(0.3)
                    f.write(b"\x01" * (4 * MB))
                    f.flush()
                    time.sleep(0.4)
                    f.write(b"\x02" * (8 * MB))
                    f.flush()

                # Before 3s debounce completes, 0 events must be logged
                time.sleep(1.2)
                db.flush(timeout=2.0)
                early_events = db.query_recent_file_events(limit=50)
                self.assertEqual(len(early_events), 0, "Should not log before 3s stability debounce")

                # Wait past 3s stability window
                time.sleep(3.2)
                db.flush(timeout=3.0)
                events = db.query_recent_file_events(limit=50)
                matching_big = [e for e in events if Path(e["path"]) == big_file]
                self.assertEqual(len(matching_big), 1, f"Expected 1 debounced event, got {matching_big}")
                self.assertEqual(matching_big[0]["size_bytes"], 12 * MB)
                self.assertEqual(matching_big[0]["tag"], "Review / Safe to Clean")

                # B) Create 20 files of 1 MB each in a subfolder -> must trigger ONE Folder Growth Alert
                burst_dir = Path(watch_dir) / "burst_folder"
                burst_dir.mkdir()
                payload_1mb = b"\x03" * MB
                for idx in range(20):
                    (burst_dir / f"chunk_{idx:02d}.dat").write_bytes(payload_1mb)

                # Wait for 3s debounce + flush (allow extra margin under disk/AV load)
                burst_alerts = []
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline:
                    time.sleep(0.5)
                    db.flush(timeout=3.0)
                    alerts = db.query_recent_growth_alerts(limit=50)
                    burst_alerts = [
                        a
                        for a in alerts
                        if os.path.normcase(a["folder_path"]) == os.path.normcase(str(burst_dir))
                    ]
                    if burst_alerts:
                        break
                # Brief extra wait to ensure no duplicate alert is emitted for the same burst
                time.sleep(1.0)
                db.flush(timeout=3.0)
                alerts = db.query_recent_growth_alerts(limit=50)
                burst_alerts = [
                    a
                    for a in alerts
                    if os.path.normcase(a["folder_path"]) == os.path.normcase(str(burst_dir))
                ]
                self.assertEqual(
                    len(burst_alerts),
                    1,
                    f"Expected exactly 1 Folder Growth Alert for 20x1MB files, got {burst_alerts}",
                )
                self.assertGreaterEqual(burst_alerts[0]["bytes_added"], 10 * MB)

                # Individual 1 MB files should NOT be logged under default >= 10 MB filter
                after_events = db.query_recent_file_events(limit=100)
                burst_file_events = [
                    e for e in after_events if os.path.normcase(e["parent_folder"]) == os.path.normcase(str(burst_dir))
                ]
                self.assertEqual(len(burst_file_events), 0)
            finally:
                monitor.stop()
                db.stop()

    def test_03_live_server_dashboard_and_open_folder_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = MonitorDatabase(db_path=Path(tmp) / "monitor.db")
            db.start()
            monitor = StorageMonitor(
                db=db,
                watch_roots=[tmp],
                debounce_seconds=3.0,
                snapshot_drive="C:\\",
                enable_initial_snapshot=False,
            )
            # Record one valid event on C:\ (an existing file) to test open-folder validation
            sample_file = Path(tmp) / "recorded_sample.log"
            sample_file.write_bytes(b"hello")
            db.record_file_event(
                path=str(sample_file),
                parent_folder=str(sample_file.parent),
                size_bytes=5,
                event_type="created",
                tag="Review / Safe to Clean",
            )
            db.flush(timeout=3.0)

            # Pick an ephemeral port for isolated unit test, or 8742 if free
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()

            app = create_app(db=db, monitor=monitor, allowed_host=f"127.0.0.1:{port}")
            config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False)
            server = uvicorn.Server(config)
            srv_thread = threading.Thread(target=server.run, daemon=True)
            srv_thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                for _ in range(30):
                    try:
                        with urllib.request.urlopen(f"{base}/api/auth/status", timeout=1.0) as resp:
                            if resp.status == 200:
                                break
                    except Exception:
                        time.sleep(0.1)

                # Setup PIN and capture session cookie (Phase 2 auth gate)
                import http.cookiejar
                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                req_setup = urllib.request.Request(
                    f"{base}/api/auth/setup",
                    data=b'{"pin": "4321"}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req_setup, timeout=2.0) as resp:
                    self.assertEqual(resp.status, 200)

                with opener.open(f"{base}/", timeout=2.0) as resp:
                    html = resp.read().decode("utf-8")
                    self.assertEqual(resp.status, 200)
                    self.assertIn("Win11 Local Monitor", html)
                    self.assertNotIn("https://cdn.", html)
                    self.assertIn("/static/vendor/tailwindcss-browser.js", html)
                    self.assertIn("/static/vendor/chart.umd.min.js", html)

                for asset in ("/static/vendor/tailwindcss-browser.js", "/static/vendor/chart.umd.min.js"):
                    with opener.open(f"{base}{asset}", timeout=2.0) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertGreater(len(resp.read()), 1000)

                # Reject unrecorded path with 403
                unrecorded = Path(tmp) / "not_in_db.txt"
                unrecorded.write_text("x", encoding="utf-8")
                req_bad = urllib.request.Request(
                    f"{base}/api/open-folder",
                    data=f'{{"path": "{str(unrecorded).replace("\\", "\\\\")}"}}'.encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(req_bad, timeout=2.0)
                self.assertEqual(ctx.exception.code, 403)
                ctx.exception.close()

                # Accept recorded path and invoke explorer.exe via argument list (mocked)
                with patch("server.subprocess.Popen") as popen_mock:
                    req_ok = urllib.request.Request(
                        f"{base}/api/open-folder",
                        data=f'{{"path": "{str(sample_file).replace("\\", "\\\\")}"}}'.encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with opener.open(req_ok, timeout=2.0) as resp:
                        self.assertEqual(resp.status, 200)
                    popen_mock.assert_called_once()
                    args, kwargs = popen_mock.call_args
                    self.assertIsInstance(args[0], list)
                    self.assertEqual(args[0][0], "explorer.exe")
                    self.assertFalse(kwargs.get("shell", False))
            finally:
                server.should_exit = True
                srv_thread.join(timeout=3.0)
                db.stop()

    def test_04_pythonw_null_stdio_logging_safe(self) -> None:
        orig_out, orig_err = sys.stdout, sys.stderr
        try:
            sys.stdout = None  # type: ignore[assignment]
            sys.stderr = None  # type: ignore[assignment]
            log = configure_logging()
            log.info("pythonw null stdout/stderr smoke test")
            self.assertIsNotNone(sys.stdout)
            self.assertIsNotNone(sys.stderr)
        finally:
            sys.stdout = orig_out
            sys.stderr = orig_err


if __name__ == "__main__":
    unittest.main()
