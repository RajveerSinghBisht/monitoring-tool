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

PROJECT_DIR = Path(__file__).resolve().parents[1]
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import uvicorn  # noqa: E402

from auth import AuthManager, SESSION_COOKIE_NAME  # noqa: E402
from database import MonitorDatabase  # noqa: E402
from server import create_app  # noqa: E402
from storage_watcher import StorageMonitor  # noqa: E402


class Phase2SecurityTests(unittest.TestCase):
    def _start_test_server(self, tmp: str):
        db = MonitorDatabase(db_path=Path(tmp) / "monitor.db")
        db.start()
        monitor = StorageMonitor(
            db=db,
            watch_roots=[tmp],
            debounce_seconds=3.0,
            snapshot_drive="C:\\",
            enable_initial_snapshot=False,
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        app = create_app(db=db, monitor=monitor, allowed_host=f"127.0.0.1:{port}")
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_config=None, access_log=False)
        server = uvicorn.Server(config)
        srv_thread = threading.Thread(target=server.run, daemon=True)
        srv_thread.start()

        base = f"http://127.0.0.1:{port}"
        for _ in range(30):
            try:
                with urllib.request.urlopen(f"{base}/api/auth/status", timeout=1.0) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.1)

        return db, monitor, server, srv_thread, port, base

    def test_01_scrypt_salt_host_validation_no_cors_and_auth_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db, _monitor, server, srv_thread, port, base = self._start_test_server(tmp)
            try:
                # 1. Host header validation (localhost / evil.com / wrong port must return 403)
                for bad_host in (f"localhost:{port}", "evil.example", "127.0.0.1:9999"):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
                    conn.request("GET", "/", headers={"Host": bad_host})
                    resp = conn.getresponse()
                    resp.read()
                    conn.close()
                    self.assertEqual(resp.status, 403, f"Expected 403 for Host={bad_host}")

                # 2. Protected routes return 401 before authentication and expose no CORS headers
                for path in ("/api/health", "/api/events", "/api/alerts", "/api/disk-history", "/api/top-growth", "/api/settings"):
                    req = urllib.request.Request(f"{base}{path}", headers={"Origin": "https://evil.example"})
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req, timeout=2.0)
                    self.assertEqual(ctx.exception.code, 401)
                    self.assertIsNone(ctx.exception.headers.get("Access-Control-Allow-Origin"))
                    ctx.exception.close()

                # 3. Initial auth status -> pin_configured=False
                with urllib.request.urlopen(f"{base}/api/auth/status", timeout=2.0) as resp:
                    status = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(status["pin_configured"])
                    self.assertFalse(status["authenticated"])

                # 4. First-launch PIN setup sets HttpOnly, SameSite=Strict cookie & scrypt hash
                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                req_setup = urllib.request.Request(
                    f"{base}/api/auth/setup",
                    data=b'{"pin": "987654"}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req_setup, timeout=2.0) as resp:
                    self.assertEqual(resp.status, 200)
                    set_cookie = resp.headers.get("Set-Cookie", "")
                    self.assertIn(f"{SESSION_COOKIE_NAME}=", set_cookie)
                    self.assertIn("HttpOnly", set_cookie)
                    self.assertIn("samesite=strict", set_cookie.lower())

                # Verify scrypt salt & hash stored in system_state (never plaintext)
                salt_hex = db.get_system_state("pin_salt")
                hash_hex = db.get_system_state("pin_hash")
                self.assertIsNotNone(salt_hex)
                self.assertIsNotNone(hash_hex)
                self.assertEqual(len(bytes.fromhex(salt_hex)), 16)
                self.assertEqual(len(bytes.fromhex(hash_hex)), 32)
                self.assertNotIn("987654", hash_hex)

                # Second setup attempt must be rejected with 409 Conflict
                req_dup = urllib.request.Request(
                    f"{base}/api/auth/setup",
                    data=b'{"pin": "1111"}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(req_dup, timeout=2.0)
                self.assertEqual(ctx.exception.code, 409)
                ctx.exception.close()

                # Authenticated request succeeds & has no CORS
                with opener.open(f"{base}/api/health", timeout=2.0) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIsNone(resp.headers.get("Access-Control-Allow-Origin"))

                # Logout revokes session
                req_logout = urllib.request.Request(f"{base}/api/auth/logout", data=b"", method="POST")
                with opener.open(req_logout, timeout=2.0) as resp:
                    self.assertEqual(resp.status, 200)

                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(f"{base}/api/health", timeout=2.0)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()
            finally:
                server.should_exit = True
                srv_thread.join(timeout=3.0)
                db.stop()

    def test_02_escalating_lockout_and_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db, _monitor, server, srv_thread, _port, base = self._start_test_server(tmp)
            try:
                cj = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

                # Setup PIN
                req_setup = urllib.request.Request(
                    f"{base}/api/auth/setup",
                    data=b'{"pin": "554433"}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req_setup, timeout=2.0) as resp:
                    self.assertEqual(resp.status, 200)

                # Logout so we test login lockout
                with opener.open(urllib.request.Request(f"{base}/api/auth/logout", data=b"", method="POST"), timeout=2.0):
                    pass

                def try_login(pin_val: str):
                    req = urllib.request.Request(
                        f"{base}/api/auth/login",
                        data=json.dumps({"pin": pin_val}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    try:
                        with opener.open(req, timeout=2.0) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))
                    except urllib.error.HTTPError as err:
                        body = json.loads(err.read().decode("utf-8"))
                        err.close()
                        return err.code, body

                # Attempt 1 wrong -> 401 (0s delay)
                code1, body1 = try_login("0000")
                self.assertEqual(code1, 401)
                self.assertEqual(body1["retry_after_seconds"], 0)

                # Attempt 2 wrong -> 429 (2s delay)
                code2, body2 = try_login("0000")
                self.assertEqual(code2, 429)
                self.assertEqual(body2["retry_after_seconds"], 2)

                # Even correct PIN during lockout must be rejected with 429
                code_locked, _ = try_login("554433")
                self.assertEqual(code_locked, 429)

                # Wait for 2s lockout to expire, then fail attempt 3 -> 429 with escalating 5s delay
                time.sleep(2.15)
                code3, body3 = try_login("0000")
                self.assertEqual(code3, 429)
                self.assertEqual(body3["retry_after_seconds"], 5)

                # Verify lockout state persisted across a fresh AuthManager instance (restart resilience)
                reloaded_auth = AuthManager(db=db)
                self.assertGreater(reloaded_auth.remaining_lockout_seconds(), 0)

                # Wait for 5s lockout to expire, then login succeeds and resets failed_attempts
                time.sleep(5.15)
                code_ok, body_ok = try_login("554433")
                self.assertEqual(code_ok, 200)
                self.assertTrue(body_ok["authenticated"])
                self.assertEqual(db.get_system_state("auth_failed_attempts"), "0")
            finally:
                server.should_exit = True
                srv_thread.join(timeout=3.0)
                db.stop()


if __name__ == "__main__":
    unittest.main()
