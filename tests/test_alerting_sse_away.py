from __future__ import annotations

import http.client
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
from unittest.mock import patch

PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import uvicorn  # noqa: E402

from auth import AuthManager  # noqa: E402
from away_tracker import AwayTracker  # noqa: E402
from database import MonitorDatabase  # noqa: E402
from server import create_app  # noqa: E402
from storage_watcher import MB, StorageMonitor, send_windows_toast  # noqa: E402


class AlertingSseAndAwayTests(unittest.TestCase):
    def _start_server(self, tmp: str):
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
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False))
        th = threading.Thread(target=server.run, daemon=True)
        th.start()

        base = f"http://127.0.0.1:{port}"
        for _ in range(30):
            try:
                with urllib.request.urlopen(f"{base}/api/auth/status", timeout=1.0):
                    break
            except Exception:
                time.sleep(0.1)

        return db, auth, monitor, away, server, th, port, base

    def test_01_tiered_midwrite_critical_alert_cooldown_and_ack(self) -> None:
        with tempfile.TemporaryDirectory() as watch_dir, tempfile.TemporaryDirectory() as db_dir:
            db = MonitorDatabase(db_path=Path(db_dir) / "monitor.db")
            db.start()
            # Lower thresholds for fast unit test: Info >= 1 MB, Critical >= 4 MB
            db.update_settings({
                "info_threshold_mb": 1.0,
                "critical_threshold_mb": 4.0,
                "critical_alert_cooldown_sec": 60,
            })
            toasts: list[tuple[str, str]] = []

            def fake_toast(title: str, body: str) -> bool:
                toasts.append((title, body))
                return True

            monitor = StorageMonitor(
                db=db,
                watch_roots=[watch_dir],
                debounce_seconds=3.0,
                snapshot_drive="C:\\",
                enable_initial_snapshot=False,
                toast_sender=fake_toast,
                process_finder=lambda _p: "writer_test.exe",
            )
            monitor.start()
            try:
                time.sleep(0.8)
                target = Path(watch_dir) / "large_stream.bin"
                with open(target, "wb") as f:
                    # Cross Critical (4 MB) immediately while still writing (before 3s debounce settles!)
                    f.write(b"\x01" * (5 * MB))
                    f.flush()
                    early_alerts = []
                    for _ in range(12):
                        time.sleep(0.2)
                        early_alerts = db.query_critical_alerts(limit=10)
                        if early_alerts:
                            break
                    self.assertEqual(len(early_alerts), 1, f"Expected immediate mid-write Critical alert, got {early_alerts}")
                    self.assertEqual(early_alerts[0]["settled"], 0)
                    self.assertEqual(early_alerts[0]["size_bytes"], 5 * MB)
                    self.assertEqual(early_alerts[0]["process_name"], "writer_test.exe")
                    self.assertGreater(early_alerts[0]["free_bytes"], 0)
                    self.assertEqual(db.get_unread_critical_count(), 1)
                    self.assertEqual(len(toasts), 1)

                    # Append another 2 MB before closing so final settled size is 7 MB
                    f.write(b"\x02" * (2 * MB))
                    f.flush()

                # Wait past 3s debounce so the provisional row settles to 7 MB without creating a duplicate alert
                settled_alerts = []
                for _ in range(30):
                    time.sleep(0.2)
                    db.flush(timeout=2.0)
                    settled_alerts = db.query_critical_alerts(limit=10)
                    if settled_alerts and settled_alerts[0]["settled"] == 1:
                        break

                self.assertEqual(len(settled_alerts), 1, "Cooldown + provisional update must avoid duplicate alerts")
                self.assertEqual(settled_alerts[0]["settled"], 1)
                self.assertEqual(settled_alerts[0]["size_bytes"], 7 * MB)
                self.assertEqual(len(toasts), 1)

                # File-no-longer-exists graceful handling during debounce
                vanishing = Path(watch_dir) / "vanish.tmp"
                vanishing.write_bytes(b"\x03" * (2 * MB))
                time.sleep(0.2)
                vanishing.unlink()
                time.sleep(0.5)
                self.assertTrue(monitor.watcher_alive)

                # Acknowledge clears unread count
                aid = settled_alerts[0]["id"]
                self.assertTrue(db.acknowledge_alert(aid))
                self.assertEqual(db.get_unread_critical_count(), 0)
            finally:
                monitor.stop()
                db.stop()

    def test_02_windows_toast_helper_handles_errors_gracefully(self) -> None:
        # Simulated toast failure (e.g. headless / sandbox / Focus Assist) must return False and never raise
        with patch("windows_toasts.InteractableWindowsToaster", side_effect=OSError("no package identity")):
            ok = send_windows_toast("Test Title", "Test Body")
            self.assertFalse(ok)

    def test_03_sse_stream_auth_live_events_and_away_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db, auth, monitor, away, server, th, port, base = self._start_server(tmp)
            try:
                # 1. SSE endpoint rejects unauthenticated requests with 401
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/api/stream", timeout=2.0)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/auth/setup",
                        data=b'{"pin": "4321"}',
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    ),
                    timeout=2.0,
                ) as resp:
                    cookie_header = resp.headers.get("Set-Cookie", "")
                    session_kv = cookie_header.split(";", 1)[0]

                # 2. Open SSE stream and verify initial snapshot + live pushed file_event & away_timeline
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
                conn.request("GET", "/api/stream", headers={"Host": f"127.0.0.1:{port}", "Cookie": session_kv})
                sse_resp = conn.getresponse()
                self.assertEqual(sse_resp.status, 200)
                self.assertIn("text/event-stream", sse_resp.getheader("Content-Type", ""))

                chunks: list[str] = []
                # Read initial snapshot event
                for _ in range(10):
                    line = sse_resp.fp.readline().decode("utf-8")
                    chunks.append(line)
                    if line == "\n" and any("event: snapshot" in c for c in chunks):
                        break
                joined_initial = "".join(chunks)
                self.assertIn("event: snapshot", joined_initial)
                self.assertIn("unread_critical_count", joined_initial)

                # Trigger live file event + Away arm + USB insertion + process launch -> pushed via SSE
                db.record_file_event(r"C:\Temp\live_sse.iso", r"C:\Temp", 150 * MB, "created", None, severity="critical")
                sid = away.arm(trigger="test_sse")
                db.record_volume_event(sid, "E:", "usb_inserted")
                db.record_process_launch(sid, 9999, "weird_tool.exe", r"C:\Users\Test\Downloads\weird_tool.exe")
                db.flush(timeout=3.0)

                pushed: list[str] = []
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    line = sse_resp.fp.readline().decode("utf-8")
                    pushed.append(line)
                    text = "".join(pushed)
                    if "event: file_event" in text and "event: away_timeline" in text:
                        break
                conn.close()
                pushed_text = "".join(pushed)
                self.assertIn("event: file_event", pushed_text)
                self.assertIn("live_sse.iso", pushed_text)
                self.assertIn("event: away_timeline", pushed_text)

                # 3. Verify Away Mode timeline pagination & flagging labels
                with opener.open(f"{base}/api/away/timeline?session_id={sid}&flagged_only=true&limit=10&offset=0", timeout=2.0) as resp:
                    tl = json.loads(resp.read().decode("utf-8"))
                    reasons = {it.get("flag_reason") for it in tl["items"]}
                    self.assertIn("USB Inserted", reasons)
                    self.assertIn("Unfamiliar Process (User/Temp Path)", reasons)

                # 4. Disarm returns full Session Report without page reload
                with opener.open(
                    urllib.request.Request(
                        f"{base}/api/away/disarm",
                        data=b'{"pin": "4321"}',
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    ),
                    timeout=2.0,
                ) as resp:
                    disarm_res = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(disarm_res["away"]["armed"])
                    self.assertIsNotNone(disarm_res["report"])
                    self.assertEqual(disarm_res["report"]["session_id"], sid)
                    self.assertEqual(disarm_res["report"]["trigger_source"], "test_sse")
                    self.assertGreaterEqual(len(disarm_res["report"]["flagged_items"]), 2)

                # 5. Non-admin cannot enable Security event 4625 monitoring
                with patch("server.is_user_admin", return_value=False):
                    req_4625 = urllib.request.Request(
                        f"{base}/api/settings",
                        data=b'{"monitor_failed_logons": true}',
                        headers={"Content-Type": "application/json"},
                        method="PUT",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as err_ctx:
                        opener.open(req_4625, timeout=2.0)
                    self.assertEqual(err_ctx.exception.code, 403)
                    err_ctx.exception.close()
            finally:
                server.should_exit = True
                th.join(timeout=3.0)
                db.stop()

    def test_04_15_day_retention_and_log_pruning(self) -> None:
        from datetime import datetime, timedelta, timezone
        from daemon import LOG_DIR, prune_old_logs

        with tempfile.TemporaryDirectory() as tmp:
            db = MonitorDatabase(db_path=Path(tmp) / "monitor.db")
            db.start()
            try:
                self.assertEqual(int(db.get_settings()["retention_days"]), 15)
                old_ts = (datetime.now(timezone.utc) - timedelta(days=16)).isoformat(timespec="seconds")
                recent_ts = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(timespec="seconds")

                db.record_file_event(r"C:\Temp\old.tmp", r"C:\Temp", 10 * MB, "created", timestamp=old_ts)
                db.record_file_event(r"C:\Temp\recent.tmp", r"C:\Temp", 10 * MB, "created", timestamp=recent_ts)
                for _ in range(70):
                    db.record_heartbeat("running", pid=111)
                db.prune_old_records(wait=True)

                events = db.query_recent_file_events(limit=20)
                self.assertEqual(len(events), 1)
                self.assertIn("recent.tmp", events[0]["path"])
            finally:
                db.stop()

        # Verify prune_old_logs removes rotated log files older than 15 days
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        old_log = LOG_DIR / "monitor.log.99"
        old_log.write_text("old", encoding="utf-8")
        old_epoch = time.time() - (16 * 86400)
        import os as _os
        _os.utime(old_log, (old_epoch, old_epoch))
        removed = prune_old_logs(retention_days=15)
        self.assertGreaterEqual(removed, 1)
        self.assertFalse(old_log.exists())

    def test_05_repeated_wrong_pin_never_hangs_or_stucks_ui(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db, auth, _monitor, away, server, th, _port, base = self._start_server(tmp)
            try:
                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                req_setup = urllib.request.Request(
                    f"{base}/api/auth/setup",
                    data=json.dumps({"pin": "246810"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req_setup, timeout=2.0) as resp:
                    self.assertEqual(resp.status, 200)

                # Sign out so we can test repeated wrong login PINs
                req_out = urllib.request.Request(f"{base}/api/auth/logout", method="POST")
                with opener.open(req_out, timeout=2.0) as resp:
                    self.assertEqual(resp.status, 200)

                # Even if db.flush raises/delays, repeated wrong PIN attempts return fast (401 -> 429)
                with patch.object(db, "flush", side_effect=TimeoutError("simulated flush timeout")):
                    for attempt_idx, expected_code in ((1, 401), (2, 429), (3, 429)):
                        t0 = time.monotonic()
                        req_bad = urllib.request.Request(
                            f"{base}/api/auth/login",
                            data=json.dumps({"pin": "000000"}).encode("utf-8"),
                            headers={"Content-Type": "application/json"},
                            method="POST",
                        )
                        with self.assertRaises(urllib.error.HTTPError) as err_ctx:
                            opener.open(req_bad, timeout=2.0)
                        elapsed = time.monotonic() - t0
                        body = json.loads(err_ctx.exception.read().decode("utf-8"))
                        err_ctx.exception.close()
                        self.assertEqual(err_ctx.exception.code, expected_code, f"Attempt {attempt_idx}")
                        self.assertLess(elapsed, 2.0)
                        if expected_code == 429:
                            self.assertGreaterEqual(int(body["retry_after_seconds"]), 1)

                # Wait out the 2s lockout, sign in cleanly, arm Away Mode, then verify wrong disarm PINs
                time.sleep(2.1)
                req_ok = urllib.request.Request(
                    f"{base}/api/auth/login",
                    data=json.dumps({"pin": "246810"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req_ok, timeout=2.0) as resp:
                    self.assertEqual(resp.status, 200)

                req_arm = urllib.request.Request(f"{base}/api/away/arm", method="POST")
                with opener.open(req_arm, timeout=2.0) as resp:
                    self.assertEqual(resp.status, 200)

                for attempt_idx, expected_code in ((1, 401), (2, 429)):
                    req_disarm_bad = urllib.request.Request(
                        f"{base}/api/away/disarm",
                        data=json.dumps({"pin": "111111"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as err_ctx:
                        opener.open(req_disarm_bad, timeout=2.0)
                    body = json.loads(err_ctx.exception.read().decode("utf-8"))
                    err_ctx.exception.close()
                    self.assertEqual(err_ctx.exception.code, expected_code, f"Disarm attempt {attempt_idx}")
                    if expected_code == 429:
                        self.assertGreaterEqual(int(body["retry_after_seconds"]), 1)
            finally:
                server.should_exit = True
                th.join(timeout=3.0)
                db.stop()

        html = (PROJECT_DIR / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn("new AbortController()", html)
        self.assertIn("btn.dataset.loading === '1'", html)
        self.assertIn("btnEl._lockTimer", html)
        self.assertIn("url !== '/api/system/stop'", html)
        self.assertIn("clearLockoutCountdown", html)


if __name__ == "__main__":
    unittest.main()
