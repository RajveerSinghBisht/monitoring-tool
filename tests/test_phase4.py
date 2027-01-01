from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import time
import unittest
import urllib.request

PROJECT_DIR = Path(__file__).resolve().parents[1]


class Phase4AutostartAndDocsTests(unittest.TestCase):
    def test_01_required_files_exist(self) -> None:
        required = [
            "daemon.py",
            "database.py",
            "away_tracker.py",
            "storage_watcher.py",
            "auth.py",
            "server.py",
            "static/index.html",
            "static/vendor/tailwindcss-browser.js",
            "static/vendor/chart.umd.min.js",
            "requirements.txt",
            "setup_autostart.ps1",
            "uninstall_autostart.ps1",
            "README.md",
        ]
        for rel in required:
            self.assertTrue((PROJECT_DIR / rel).exists(), f"Missing required file: {rel}")

    def test_02_powershell_scripts_parse_cleanly(self) -> None:
        ps_cmd = (
            "$ErrorActionPreference = 'Stop'; "
            "foreach ($f in @('setup_autostart.ps1', 'uninstall_autostart.ps1')) { "
            "$tokens = $null; $errors = $null; "
            "$p = Join-Path '" + str(PROJECT_DIR).replace("'", "''") + "' $f; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$tokens, [ref]$errors); "
            "if ($errors.Count -gt 0) { throw ($errors | Out-String) } "
            "}"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, f"PowerShell syntax error: {res.stderr}\n{res.stdout}")

    def test_03_readme_documents_limitations_and_phases(self) -> None:
        readme = (PROJECT_DIR / "README.md").read_text(encoding="utf-8")
        for needle in (
            "pip install -r requirements.txt",
            "Phase 1",
            "Phase 2",
            "Phase 3",
            "Phase 4",
            "Task Manager",
            "Defender",
            "window titles",
            "psutil",
        ):
            self.assertIn(needle, readme)

    def test_04_pythonw_launch_serves_dashboard(self) -> None:
        pythonw = PROJECT_DIR / "venv" / "Scripts" / "pythonw.exe"
        self.assertTrue(pythonw.exists(), f"Expected {pythonw}")

        proc = subprocess.Popen(
            [str(pythonw), str(PROJECT_DIR / "daemon.py")],
            cwd=str(PROJECT_DIR),
        )
        try:
            ready = False
            for _ in range(40):
                try:
                    with urllib.request.urlopen("http://127.0.0.1:8742/api/auth/status", timeout=1.0) as resp:
                        if resp.status == 200:
                            ready = True
                            break
                except Exception:
                    time.sleep(0.25)
            self.assertTrue(ready, "pythonw.exe daemon failed to respond on http://127.0.0.1:8742")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    unittest.main()
