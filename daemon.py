"""Main daemon entrypoint: single process, multiple threads, rotating file logging, uvicorn on 127.0.0.1:8742."""

from __future__ import annotations

import io
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import signal
import sys
import threading
import time

import uvicorn

from auth import AuthManager
from away_tracker import AwayTracker
from database import APP_DIR, DEFAULT_DB_PATH, MonitorDatabase
from server import create_app
from storage_watcher import StorageMonitor

HOST = "127.0.0.1"
PORT = 8742
LOG_DIR = APP_DIR / "logs"
LOG_FILE = LOG_DIR / "monitor.log"


def configure_logging() -> logging.Logger:
    """Configure rotating file logging safe under pythonw.exe (stdout/stderr may be None)."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    # Replace None stdio streams under pythonw.exe so libraries expecting streams never fail
    if sys.stdout is None:
        sys.stdout = io.StringIO()
    if sys.stderr is None:
        sys.stderr = io.StringIO()

    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(threadName)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = RotatingFileHandler(
        str(LOG_FILE),
        maxBytes=1 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(fmt)

    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.handlers.clear()
    root.addHandler(file_handler)

    if not isinstance(sys.stderr, io.StringIO):
        stream_handler = logging.StreamHandler(sys.stderr)
        stream_handler.setFormatter(fmt)
        root.addHandler(stream_handler)

    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(name)
        uv_logger.handlers.clear()
        uv_logger.propagate = True

    return logging.getLogger("win11_monitor.daemon")


def prune_old_logs(retention_days: int = 15) -> int:
    """Delete rotated monitor.log.* files older than retention_days."""
    if not LOG_DIR.is_dir():
        return 0
    cutoff = time.time() - (max(1, int(retention_days)) * 86400.0)
    removed = 0
    for p in LOG_DIR.glob("monitor.log.*"):
        try:
            if p.is_file() and p.stat().st_mtime < cutoff:
                p.unlink()
                removed += 1
        except OSError:
            continue
    return removed


class MonitorDaemon:
    """Coordinates SQLite writer, auth, storage monitor, Away Mode tracker, and FastAPI server."""

    def __init__(
        self,
        db_path: Path | str = DEFAULT_DB_PATH,
        watch_root: str = r"C:\\",
        host: str = HOST,
        port: int = PORT,
    ) -> None:
        self.db = MonitorDatabase(db_path=db_path)
        self.db.init_db()
        self.auth = AuthManager(db=self.db)
        self.monitor = StorageMonitor(
            db=self.db,
            watch_roots=[watch_root],
            snapshot_drive=watch_root,
            enable_initial_snapshot=True,
        )
        self.away = AwayTracker(
            db=self.db,
            auth=self.auth,
            get_hotkey=lambda: str(self.db.get_settings().get("away_hotkey", "Ctrl+Alt+Shift+L")),
            is_excluded_fn=self.monitor.is_excluded,
        )
        self.host = host
        self.port = port
        self._stop_event = threading.Event()
        self._heartbeat_thread: threading.Thread | None = None
        self._uvicorn_server: uvicorn.Server | None = None
        self._logger = logging.getLogger("win11_monitor.daemon")

        self.app = create_app(
            db=self.db,
            monitor=self.monitor,
            auth=self.auth,
            away=self.away,
            allowed_host=f"{self.host}:{self.port}",
            on_shutdown_request=self.request_shutdown,
        )

    def request_shutdown(self) -> None:
        if self._uvicorn_server is not None:
            self._logger.info("Shutdown requested via dashboard")
            self._uvicorn_server.should_exit = True

    def start_background_services(self) -> None:
        self.db.start()
        days = int(self.db.get_settings().get("retention_days", 15))
        self.db.prune_old_records(retention_days=days)
        prune_old_logs(retention_days=days)
        self.away.record_startup_lifecycle()
        self.db.record_heartbeat(status="running", pid=os.getpid())

        self._stop_event.clear()
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="heartbeat-pruner",
            daemon=True,
        )
        self._heartbeat_thread.start()
        self.monitor.start()
        self.away.start()
        self._logger.info("Starting Windows 11 Monitor (pid=%d)", os.getpid())

    def stop_background_services(self) -> None:
        self._stop_event.set()
        try:
            self.away.record_clean_shutdown("daemon_exit")
        except Exception:
            self._logger.exception("Error recording clean shutdown")
        self.away.stop()
        self.monitor.stop()
        if self._heartbeat_thread is not None:
            self._heartbeat_thread.join(timeout=5.0)
        self.db.stop()
        self._logger.info("Shutting down Windows 11 Monitor...")

    def _heartbeat_loop(self) -> None:
        last_prune = time.monotonic()
        while not self._stop_event.wait(5.0):
            try:
                self.db.record_heartbeat(status="running", pid=os.getpid())
                if (time.monotonic() - last_prune) >= 3600.0:
                    days = int(self.db.get_settings().get("retention_days", 15))
                    self.db.prune_old_records(retention_days=days)
                    prune_old_logs(retention_days=days)
                    last_prune = time.monotonic()
            except Exception:
                self._logger.exception("Error in heartbeat loop")

    def run_forever(self) -> None:
        self.start_background_services()
        config = uvicorn.Config(
            app=self.app,
            host=self.host,
            port=self.port,
            log_config=None,
            access_log=False,
        )
        server = uvicorn.Server(config)
        self._uvicorn_server = server

        def _handle_signal(signum: int, _frame: object) -> None:
            self._logger.info("Received signal %s; shutting down", signum)
            server.should_exit = True

        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _handle_signal)
                except ValueError:
                    pass

        try:
            server.run()
        finally:
            self.stop_background_services()


def main() -> None:
    configure_logging()
    daemon = MonitorDaemon()
    daemon.run_forever()


if __name__ == "__main__":
    main()
