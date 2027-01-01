# Windows 11 Local Storage & Away Monitor

A locally running Windows 11 monitoring daemon and offline-capable web dashboard served exclusively on `http://127.0.0.1:8742`.

## Architecture

- **One process, multiple threads** orchestrated by `daemon.py`:
  - **Single SQLite writer thread** (`database.py`): all threads enqueue writes into a `queue.Queue`; a dedicated writer thread batches inserts into `monitor.db` in `WAL` mode (`PRAGMA journal_mode=WAL`).
  - **Dual durability pragmas**: `PRAGMA synchronous=NORMAL` for high-volume storage events, snapshots, and heartbeats; `PRAGMA synchronous=FULL` for `system_state` and Away Mode tables (`away_events`, `window_activity`, `process_launches`, `volume_events`, `away_file_events`).
  - **5-second heartbeat** and **15-day automatic retention pruning** (configurable; compacts SQLite WAL and deletes rotated logs older than retention).
  - **Self-exclusion**: the application folder and `monitor.db` / `-wal` / `-shm` are always excluded from filesystem monitoring.
  - **`pythonw.exe` safe logging**: sets `uvicorn(..., log_config=None)`, replaces `None` stdio streams safely, and logs to `logs/monitor.log` using `RotatingFileHandler`.
- **Offline UI**: `static/index.html` uses vanilla JS and locally vendored Tailwind CSS & Chart.js in `static/vendor/` (no CDN calls).

## Project Files

- `daemon.py` — Entry point, rotating file logging, heartbeat thread, `StorageMonitor`, `AwayTracker`, and `uvicorn` server on `127.0.0.1:8742`.
- `database.py` — SQLite WAL manager, queue-backed writer thread, retention pruning, and queries.
- `storage_watcher.py` — Recursive `C:\` `watchdog` monitor, 3-second size-stability debounce, configurable size filter + rate limit, rolling 5-minute folder growth alerts, scheduled snapshots, and periodic reconciliation scan.
- `auth.py` — First-launch `hashlib.scrypt` PIN hashing with per-user random salt, persistent escalating lockouts, and random `HttpOnly`/`SameSite=Strict` session tokens.
- `away_tracker.py` — Hidden Win32 window message pump (`WTSRegisterSessionNotification`, `RegisterHotKey`, `WM_QUERYENDSESSION`), 2-second foreground window merging & `psutil` process launch polling, WMI `Win32_VolumeChangeEvent` watcher (`CoInitialize` per thread), and user-folder (`Desktop`, `Documents`, `Downloads`, `Pictures`) file watcher.
- `server.py` — FastAPI API & static dashboard with strict `Host: 127.0.0.1:8742` validation, no CORS, and Explorer parent-folder launcher (`subprocess.Popen` argument list, validated against `file_events`).
- `static/index.html` — Single-page dark dashboard.
- `requirements.txt` — Pinned Python dependencies.
- `setup_autostart.ps1` / `uninstall_autostart.ps1` — Task Scheduler registration/removal scripts.

---

## Setup & Installation

From the `monitor-tool` directory (Python 3.11+ required):

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Run Manually (with console)

```powershell
venv\Scripts\python.exe daemon.py
```

### Run Backgrounded (no console window)

```powershell
venv\Scripts\pythonw.exe daemon.py
```

Open `http://127.0.0.1:8742` in your browser. On first launch, set your dashboard PIN.

---

## Autostart (Task Scheduler)

Register the monitor to launch at user logon using `pythonw.exe` (no console window):

```powershell
powershell -ExecutionPolicy Bypass -File .\setup_autostart.ps1
```

To register and start immediately:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup_autostart.ps1 -StartNow
```

To remove the scheduled task (and optionally stop the running background process):

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall_autostart.ps1 -StopProcess
```

> Note: The Task Scheduler entry and `pythonw.exe` process are transparent and visible in Windows Task Scheduler, Task Manager, and `logs/monitor.log`.

---

## Testing Each Phase

### Automated Verification Suite

Run all automated tests from the workspace root (`e:\Files\ATLAS\Atlas`) or inside `monitor-tool`:

```powershell
venv\Scripts\python.exe -m unittest discover -s tests -p "test_phase*.py" -v
```

### Manual Verification Per Phase

1. **Phase 1 — C: Drive Storage Monitor:**
   - Start `daemon.py`, open `http://127.0.0.1:8742`, and click **Run Snapshot Now** to populate `C:` free-space history and Top Growth in Last 24h.
   - Copy or download a file `>= 10 MB` (e.g., `.tmp` or `.exe`) into a non-excluded folder (such as `C:\Temp`) and confirm one debounced row appears after 3 seconds, tagged `Review / Safe to Clean` if `.tmp`/`.log`/`.dmp`/`.msi`/`.exe`.
   - Click **Open Folder** on a logged row to confirm Windows Explorer opens the parent directory.
2. **Phase 2 — PIN Auth & Dashboard Security:**
   - Verify first launch prompts for PIN setup; refresh the page and confirm the `HttpOnly`, `SameSite=Strict` session cookie keeps you signed in.
   - Click **Lock / Logout**, enter a wrong PIN multiple times, and confirm the escalating lockout delay triggers (`429` countdown).
   - Confirm visiting `http://localhost:8742` fails the `Host` header check with `403`.
3. **Phase 3 — Away Mode:**
   - Press `Win+L` (or `Ctrl+Alt+Shift+L`, or **Arm Away Mode** on the dashboard).
   - Unlock Windows: confirm Away Mode stays **ARMED** until you enter your PIN in **Disarm (PIN Required)**.
   - While armed, switch between windows, launch a program, plug in a USB drive, and create/rename/delete a small file in `Desktop`, `Documents`, `Downloads`, or `Pictures`, then inspect the **Away Mode Activity Log** tabs.
   - Terminate the process abruptly (`taskkill /F`) and restart `daemon.py` to confirm `"Unclean shutdown or power loss"` is logged with the last heartbeat timestamp.
4. **Phase 4 — Autostart & `pythonw.exe`:**
   - Run `.\setup_autostart.ps1 -StartNow`, verify no console window opens, confirm `http://127.0.0.1:8742` responds, and check `logs\monitor.log`.
   - Sign out and sign back in to confirm logon autostart, then test `.\uninstall_autostart.ps1 -StopProcess`.

---

## Known Limitations

- **Local Account Privilege:** Any user or process running under your Windows account (or an administrator) can terminate `pythonw.exe` in Task Manager, unregister the Task Scheduler task, or delete/modify `monitor.db`.
- **Antivirus / Defender Heuristics:** Security tools such as Windows Defender may flag hidden Win32 window title polling (`GetWindowText`), global hotkey registration (`RegisterHotKey`), or `pythonw.exe` logon persistence for review. This app is strictly local (`127.0.0.1:8742`) and is not designed or claimed to be undetectable.
- **Sensitive Window Titles:** Foreground window titles logged during Away Mode are stored verbatim in `monitor.db` and may contain sensitive text such as document names, browser tab titles, or email subjects.
- **Process Polling Granularity:** Newly launched processes are detected via 2-second `psutil` polling rather than WMI `Win32_ProcessStartTrace` so the daemon runs without UAC administrator elevation; very short-lived processes that start and exit between 2-second polls may not be captured.
- **Excluded System Storage Areas:** `C:\Windows\WinSxS`, `C:\$Recycle.Bin`, `C:\System Volume Information` (Volume Shadow Copies), `pagefile.sys`, `hiberfil.sys`, and browser cache internals are excluded from per-file events and reflected via drive-level `C:` free-space snapshots.
- **Windows Focus Assist & Toast Notifications:** Critical file alerts (`>= 100 MB` by default) dispatch native Windows toast notifications via `windows-toasts`. When **Focus Assist / Do Not Disturb** is active on Windows 11, toast popups may be suppressed by Windows; persistent dashboard alerts and the unread Alerts badge still record and display every Critical alert until acknowledged.
- **Failed Logon Monitoring (Security Event 4625):** Optional and **off by default**. Reading the Windows Security Event Log requires running the daemon elevated as Administrator; non-admin sessions cannot enable Event `4625` monitoring.
- **Live Streaming (SSE):** The dashboard uses an authenticated Server-Sent Events stream (`/api/stream`) rather than HTTP polling to receive real-time file events, tiered alerts, Away Mode timeline updates, and heartbeats.
