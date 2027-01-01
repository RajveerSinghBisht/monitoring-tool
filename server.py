"""FastAPI dashboard API, authenticated SSE stream, tiered alerts, Away Mode reports, and static UI server."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
from pathlib import Path
import subprocess
import threading
import time
from typing import Any, Callable, Literal

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from auth import AuthManager, SESSION_COOKIE_NAME, SESSION_TTL_SECONDS
from away_tracker import AwayTracker, is_user_admin
from database import APP_DIR, MonitorDatabase
from storage_watcher import StorageMonitor

logger = logging.getLogger("win11_monitor.server")

STATIC_DIR = APP_DIR / "static"


class PinRequest(BaseModel):
    pin: str = Field(min_length=1, max_length=128)


class ChangePinRequest(BaseModel):
    current_pin: str = Field(min_length=1, max_length=128)
    new_pin: str = Field(min_length=4, max_length=64)


class SettingsUpdate(BaseModel):
    threshold_mode: Literal["gte", "lt", "range"] | None = None
    threshold_mb: float | None = Field(default=None, ge=0.0, le=1000000.0)
    info_threshold_mb: float | None = Field(default=None, ge=0.0, le=1000000.0)
    critical_threshold_mb: float | None = Field(default=None, ge=0.1, le=1000000.0)
    critical_alert_cooldown_sec: int | None = Field(default=None, ge=5, le=86400)
    range_min_mb: float | None = Field(default=None, ge=0.0, le=1000000.0)
    range_max_mb: float | None = Field(default=None, ge=0.0, le=1000000.0)
    rate_limit_per_min: int | None = Field(default=None, ge=1, le=10000)
    folder_growth_threshold_mb: float | None = Field(default=None, ge=0.1, le=100000.0)
    folder_growth_window_sec: int | None = Field(default=None, ge=10, le=86400)
    snapshot_interval_min: int | None = Field(default=None, ge=1, le=1440)
    reconcile_interval_min: int | None = Field(default=None, ge=1, le=1440)
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    away_hotkey: str | None = Field(default=None, min_length=3, max_length=64)
    monitor_failed_logons: bool | None = None
    exclusions: list[str] | None = None


class OpenFolderRequest(BaseModel):
    path: str | None = None
    event_id: int | None = None


def create_app(
    db: MonitorDatabase,
    monitor: StorageMonitor,
    auth: AuthManager | None = None,
    away: AwayTracker | None = None,
    allowed_host: str = "127.0.0.1:8742",
    on_shutdown_request: Callable[[], None] | None = None,
) -> FastAPI:
    """Build the FastAPI application bound to DB, StorageMonitor, AuthManager, and AwayTracker."""
    auth_mgr = auth if auth is not None else AuthManager(db=db)
    app = FastAPI(title="Win11 Local Monitor", docs_url=None, redoc_url=None)

    expected_host = allowed_host.strip().lower()
    public_api_paths = {
        "/api/auth/status",
        "/api/auth/setup",
        "/api/auth/login",
        "/api/auth/logout",
    }

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Callable[[Request], Any]) -> Response:
        req_host = (request.headers.get("host") or "").strip().lower()
        if req_host != expected_host:
            return JSONResponse(status_code=403, content={"detail": "Forbidden Host header"})

        path = request.url.path
        if path.startswith("/api/") and path not in public_api_paths:
            token = request.cookies.get(SESSION_COOKIE_NAME)
            if not auth_mgr.is_valid_session(token):
                return JSONResponse(status_code=401, content={"detail": "Authentication required"})

        return await call_next(request)

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        index_path = STATIC_DIR / "index.html"
        if not index_path.is_file():
            raise HTTPException(status_code=404, detail="Dashboard UI not found")
        return FileResponse(str(index_path))

    # ------------------------------------------------------------------
    # Authentication Endpoints
    # ------------------------------------------------------------------

    @app.get("/api/auth/status")
    def api_auth_status(request: Request) -> dict[str, Any]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        return {
            "pin_configured": auth_mgr.is_pin_configured(),
            "authenticated": auth_mgr.is_valid_session(token),
            "lockout_seconds": auth_mgr.remaining_lockout_seconds(),
        }

    @app.post("/api/auth/setup")
    def api_auth_setup(body: PinRequest, response: Response) -> dict[str, Any]:
        if auth_mgr.is_pin_configured():
            raise HTTPException(status_code=409, detail="PIN is already configured.")
        try:
            auth_mgr.setup_pin(body.pin)
        except PermissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        token = auth_mgr.create_session()
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return {"authenticated": True, "pin_configured": True}

    @app.post("/api/auth/login")
    def api_auth_login(body: PinRequest) -> Response:
        if not auth_mgr.is_pin_configured():
            raise HTTPException(status_code=400, detail="PIN is not configured yet.")

        ok, retry_after, failed_attempts, token = auth_mgr.attempt_login(body.pin)
        if not ok:
            status_code = 429 if retry_after > 0 else 401
            detail = (
                f"Too many failed attempts. Retry in {retry_after}s."
                if retry_after > 0
                else "Invalid PIN."
            )
            return JSONResponse(
                status_code=status_code,
                content={
                    "detail": detail,
                    "retry_after_seconds": retry_after,
                    "failed_attempts": failed_attempts,
                },
            )

        resp = JSONResponse(status_code=200, content={"authenticated": True})
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token or "",
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return resp

    @app.post("/api/auth/logout")
    def api_auth_logout(request: Request, response: Response) -> dict[str, Any]:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        auth_mgr.revoke_session(token)
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        return {"authenticated": False}

    @app.post("/api/auth/change-pin")
    def api_auth_change_pin(body: ChangePinRequest) -> Response:
        try:
            ok, retry_after, failed_attempts = auth_mgr.change_pin(body.current_pin, body.new_pin)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if not ok:
            status_code = 429 if retry_after > 0 else 401
            detail = (
                f"Too many failed attempts. Retry in {retry_after}s."
                if retry_after > 0
                else "Current PIN is incorrect."
            )
            return JSONResponse(
                status_code=status_code,
                content={
                    "detail": detail,
                    "retry_after_seconds": retry_after,
                    "failed_attempts": failed_attempts,
                },
            )
        return JSONResponse(status_code=200, content={"status": "pin_updated"})

    # ------------------------------------------------------------------
    # Shared Health Helper & Authenticated SSE Stream
    # ------------------------------------------------------------------

    def _protected_exclusions() -> list[str]:
        return [str(APP_DIR), *[str(p) for p in db.get_excluded_db_paths()]]

    def _build_health_payload() -> dict[str, Any]:
        stats = db.get_summary_stats()
        stats.update(
            {
                "status": "ok",
                "watcher_alive": monitor.watcher_alive,
                "rate_limited_count": monitor.rate_limited_count,
                "last_snapshot_duration_sec": monitor.last_snapshot_duration_sec,
                "snapshot_status": monitor.get_snapshot_status(),
                "cleanable_summary": db.get_cleanable_summary(),
                "can_stop": on_shutdown_request is not None,
                "away_armed": away.is_armed() if away is not None else False,
                "is_admin": is_user_admin(),
                "protected_exclusions": _protected_exclusions(),
            }
        )
        return stats

    def _build_away_status() -> dict[str, Any]:
        if away is None:
            return {
                "armed": False,
                "current_session_id": "",
                "armed_at": "",
                "trigger_source": "",
                "hotkey": str(db.get_settings().get("away_hotkey", "")),
                "is_admin": is_user_admin(),
                "monitor_failed_logons": bool(db.get_settings().get("monitor_failed_logons", False)),
                "counters": db.query_away_session_counters(),
                "watched_user_folders": [],
            }
        return away.get_status()

    @app.get("/api/stream")
    async def api_stream(request: Request) -> StreamingResponse:
        loop = asyncio.get_running_loop()
        q = db.event_bus.subscribe(loop)

        async def event_generator():
            try:
                initial = {
                    "health": _build_health_payload(),
                    "away": _build_away_status(),
                }
                yield f"event: snapshot\ndata: {json.dumps(initial)}\n\n"

                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        msg = await asyncio.wait_for(q.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue

                    ev_name = msg["event"]
                    payload = msg["data"]
                    if ev_name == "heartbeat" and isinstance(payload, dict):
                        payload = {**payload, "health": _build_health_payload()}
                    yield f"event: {ev_name}\ndata: {json.dumps(payload)}\n\n"
            except asyncio.CancelledError:
                pass
            finally:
                db.event_bus.unsubscribe(q)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    # ------------------------------------------------------------------
    # Storage, Tiered Alerts & Health Endpoints
    # ------------------------------------------------------------------

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        return _build_health_payload()

    @app.get("/api/events")
    def api_events(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        search: str | None = Query(default=None, max_length=260),
        tag: str | None = Query(default=None, max_length=64),
        event_type: str | None = Query(default=None, max_length=32),
        ext: str | None = Query(default=None, max_length=32),
        folder: str | None = Query(default=None, max_length=260),
        severity: Literal["info", "critical"] | None = Query(default=None),
        sort: Literal["time_desc", "time_asc", "size_desc", "size_asc", "severity_desc"] = Query(default="time_desc"),
    ) -> dict[str, Any]:
        rows = db.query_recent_file_events(
            limit=limit,
            offset=offset,
            search=search or None,
            tag=tag or None,
            event_type=event_type or None,
            ext=ext or None,
            folder=folder or None,
            severity=severity or None,
            sort=sort,
        )
        return {"events": rows, "items": rows}

    @app.get("/api/alerts")
    def api_alerts(
        limit: int = Query(default=50, ge=1, le=200),
        unacknowledged_only: bool = Query(default=False),
    ) -> dict[str, Any]:
        growth = db.query_recent_growth_alerts(limit=limit)
        critical = db.query_critical_alerts(limit=limit, unacknowledged_only=unacknowledged_only)
        unread = db.get_unread_critical_count()
        return {
            "alerts": growth,
            "items": growth,
            "critical_alerts": critical,
            "unread_critical_count": unread,
        }

    @app.post("/api/alerts/{alert_id}/ack")
    def api_ack_alert(alert_id: int) -> dict[str, Any]:
        ok = db.acknowledge_alert(alert_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Alert not found")
        return {
            "status": "acknowledged",
            "id": alert_id,
            "unread_critical_count": db.get_unread_critical_count(),
        }

    @app.post("/api/alerts/ack-all")
    def api_ack_all_alerts() -> dict[str, Any]:
        count = db.acknowledge_all_alerts()
        return {
            "status": "acknowledged_all",
            "acknowledged_count": count,
            "unread_critical_count": 0,
        }

    @app.get("/api/disk-history")
    def api_disk_history(hours: int = Query(default=168, ge=1, le=24 * 365)) -> dict[str, Any]:
        rows = db.query_disk_history(hours=hours)
        return {"history": rows, "items": rows}

    @app.get("/api/snapshots/latest")
    def api_snapshots_latest() -> dict[str, Any]:
        return db.query_latest_snapshots()

    @app.get("/api/top-growth")
    def api_top_growth(limit: int = Query(default=10, ge=1, le=50)) -> dict[str, Any]:
        return db.query_top_growth_24h(limit=limit)

    @app.post("/api/snapshot/run")
    def api_run_snapshot() -> dict[str, Any]:
        started = monitor.trigger_snapshot(force=True)
        return {"status": "started" if started else "already_running"}

    @app.post("/api/prune/run")
    def api_run_prune() -> dict[str, Any]:
        db.prune_old_records(wait=True)
        return {"status": "pruned"}

    @app.get("/api/settings")
    def api_get_settings() -> dict[str, Any]:
        return {
            "settings": db.get_settings(),
            "is_admin": is_user_admin(),
            "protected_exclusions": _protected_exclusions(),
        }

    @app.put("/api/settings")
    def api_update_settings(body: SettingsUpdate) -> dict[str, Any]:
        updates = {k: v for k, v in body.model_dump().items() if v is not None}
        cur = db.get_settings()
        if updates.get("monitor_failed_logons") is True and not is_user_admin():
            raise HTTPException(
                status_code=403,
                detail="Administrator privileges are required to monitor Windows Security event 4625.",
            )
        if "info_threshold_mb" in updates or "critical_threshold_mb" in updates:
            info_mb = updates.get("info_threshold_mb", cur.get("info_threshold_mb", 10.0))
            crit_mb = updates.get("critical_threshold_mb", cur.get("critical_threshold_mb", 100.0))
            if info_mb > crit_mb:
                raise HTTPException(
                    status_code=400,
                    detail="info_threshold_mb must be <= critical_threshold_mb",
                )
        if "range_min_mb" in updates or "range_max_mb" in updates:
            min_mb = updates.get("range_min_mb", cur.get("range_min_mb", 1.0))
            max_mb = updates.get("range_max_mb", cur.get("range_max_mb", 50.0))
            if min_mb > max_mb:
                raise HTTPException(status_code=400, detail="range_min_mb must be <= range_max_mb")
        if "exclusions" in updates:
            updates["exclusions"] = [x.strip() for x in updates["exclusions"] if x and x.strip()]
        saved = db.update_settings(updates, wait=True)
        if "away_hotkey" in updates and away is not None:
            away.reload_hotkey()
        return {
            "settings": saved,
            "is_admin": is_user_admin(),
            "protected_exclusions": _protected_exclusions(),
        }

    @app.post("/api/open-folder")
    def api_open_folder(req: OpenFolderRequest) -> dict[str, Any]:
        target_path: str | None = None

        if req.event_id is not None:
            row = db.get_event_by_id(req.event_id)
            if not row:
                raise HTTPException(status_code=404, detail="Event not found")
            target_path = row["path"]
        elif req.path:
            if "\x00" in req.path:
                raise HTTPException(status_code=400, detail="Invalid path")
            if not db.event_path_exists(req.path):
                raise HTTPException(status_code=403, detail="Path is not in recorded events")
            target_path = req.path
        else:
            raise HTTPException(status_code=400, detail="Provide path or event_id")

        try:
            resolved = Path(target_path).resolve(strict=False)
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"Cannot resolve path: {exc}") from exc

        if not resolved.is_absolute():
            raise HTTPException(status_code=400, detail="Path must be absolute")

        parent = resolved.parent
        if not parent.is_dir():
            raise HTTPException(status_code=404, detail="Parent folder no longer exists")

        try:
            subprocess.Popen(["explorer.exe", str(parent)], shell=False)
        except OSError as exc:
            logger.exception("Failed to open Explorer for %s", resolved)
            raise HTTPException(status_code=500, detail=f"Failed to launch Explorer: {exc}") from exc

        return {"status": "opened", "folder": str(parent)}

    # ------------------------------------------------------------------
    # Away Mode Endpoints (Status, Arm/Disarm, Paginated Timeline, Reports)
    # ------------------------------------------------------------------

    @app.get("/api/away/status")
    def api_away_status() -> dict[str, Any]:
        return _build_away_status()

    @app.post("/api/away/arm")
    def api_away_arm() -> dict[str, Any]:
        if away is None:
            raise HTTPException(status_code=503, detail="AwayTracker is not initialized")
        away.arm(trigger="dashboard")
        return away.get_status()

    @app.post("/api/away/disarm")
    def api_away_disarm(body: PinRequest) -> Response:
        if away is None:
            raise HTTPException(status_code=503, detail="AwayTracker is not initialized")
        prev_sid = str(away.get_status().get("current_session_id") or "")
        try:
            ok, retry_after, failed_attempts = away.disarm(body.pin)
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if not ok:
            status_code = 429 if retry_after > 0 else 401
            detail = (
                f"Too many failed attempts. Retry in {retry_after}s."
                if retry_after > 0
                else "Invalid PIN."
            )
            return JSONResponse(
                status_code=status_code,
                content={
                    "detail": detail,
                    "retry_after_seconds": retry_after,
                    "failed_attempts": failed_attempts,
                },
            )
        report = db.query_away_session_report(prev_sid) if prev_sid else None
        return JSONResponse(
            status_code=200,
            content={"status": "disarmed", "away": away.get_status(), "report": report},
        )

    @app.get("/api/away/timeline")
    def api_away_timeline(
        session_id: str | None = Query(default=None, max_length=64),
        categories: str | None = Query(default=None, max_length=128),
        flagged_only: bool = Query(default=False),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        cat_set = {c.strip() for c in categories.split(",") if c.strip()} if categories else None
        return db.query_away_timeline(
            session_id=session_id or None,
            categories=cat_set,
            flagged_only=flagged_only,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/away/report")
    def api_away_report(session_id: str = Query(min_length=1, max_length=64)) -> dict[str, Any]:
        return db.query_away_session_report(session_id)

    @app.get("/api/away/activity")
    def api_away_activity(
        session_id: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        sessions = db.query_away_sessions(limit=30)
        selected_sid = session_id or None
        return {
            "sessions": sessions,
            "selected_session_id": selected_sid,
            "events": db.query_away_events(limit=limit, session_id=selected_sid),
            "windows": db.query_window_activity(limit=limit, session_id=selected_sid),
            "app_usage": db.query_app_usage(session_id=selected_sid),
            "processes": db.query_process_launches(limit=limit, session_id=selected_sid),
            "volumes": db.query_volume_events(limit=limit, session_id=selected_sid),
            "files": db.query_away_file_events(limit=limit, session_id=selected_sid),
        }

    # ------------------------------------------------------------------
    # Export & System Control Endpoints
    # ------------------------------------------------------------------

    @app.get("/api/export/events")
    def api_export_events(
        format: Literal["csv", "json"] = Query(default="csv"),
        search: str | None = Query(default=None, max_length=260),
        tag: str | None = Query(default=None, max_length=64),
        event_type: str | None = Query(default=None, max_length=32),
        ext: str | None = Query(default=None, max_length=32),
        folder: str | None = Query(default=None, max_length=260),
        severity: Literal["info", "critical"] | None = Query(default=None),
        sort: Literal["time_desc", "time_asc", "size_desc", "size_asc", "severity_desc"] = Query(default="time_desc"),
        limit: int = Query(default=2000, ge=1, le=10000),
    ) -> Response:
        rows = db.query_recent_file_events(
            limit=limit,
            offset=0,
            search=search or None,
            tag=tag or None,
            event_type=event_type or None,
            ext=ext or None,
            folder=folder or None,
            severity=severity or None,
            sort=sort,
        )
        if format == "json":
            return Response(
                content=json.dumps({"events": rows}, indent=2),
                media_type="application/json",
                headers={"Content-Disposition": 'attachment; filename="file_events.json"'},
            )

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["id", "timestamp", "severity", "event_type", "size_bytes", "tag", "process_name", "parent_folder", "path"])
        for r in rows:
            writer.writerow([
                r["id"],
                r["timestamp"],
                r.get("severity", "info"),
                r["event_type"],
                r["size_bytes"],
                r["tag"] or "",
                r.get("process_name") or "",
                r["parent_folder"],
                r["path"],
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="file_events.csv"'},
        )

    @app.get("/api/export/away")
    def api_export_away(
        format: Literal["csv", "json"] = Query(default="json"),
        session_id: str | None = Query(default=None, max_length=64),
        limit: int = Query(default=1000, ge=1, le=10000),
    ) -> Response:
        sid = session_id or None
        events = db.query_away_events(limit=limit, session_id=sid)
        windows = db.query_window_activity(limit=limit, session_id=sid)
        app_usage = db.query_app_usage(session_id=sid)
        processes = db.query_process_launches(limit=limit, session_id=sid)
        volumes = db.query_volume_events(limit=limit, session_id=sid)
        files = db.query_away_file_events(limit=limit, session_id=sid)
        report = db.query_away_session_report(sid) if sid else None

        if format == "json":
            payload = {
                "session_id": sid or "all",
                "report": report,
                "events": events,
                "app_usage": app_usage,
                "windows": windows,
                "processes": processes,
                "volumes": volumes,
                "files": files,
            }
            return Response(
                content=json.dumps(payload, indent=2),
                media_type="application/json",
                headers={"Content-Disposition": 'attachment; filename="away_activity.json"'},
            )

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["category", "session_id", "timestamp", "name_or_type", "detail_or_path", "extra"])
        for e in events:
            writer.writerow(["away_event", e["session_id"], e["timestamp"], e["event_type"], e["detail"] or "", ""])
        for w in windows:
            writer.writerow(["window", w["session_id"], w["started_at"], w["process_name"], w["window_title"], f"{w['duration_seconds']:.2f}s"])
        for p in processes:
            writer.writerow(["process", p["session_id"], p["timestamp"], p["process_name"], p["exe_path"] or "", f"pid={p['pid']}"])
        for v in volumes:
            writer.writerow(["volume", v["session_id"], v["timestamp"], v["event_type"], v["drive_name"], ""])
        for f in files:
            writer.writerow(["away_file", f["session_id"], f["timestamp"], f["event_type"], f["path"], f"{f['size_bytes']} B"])

        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="away_activity.csv"'},
        )

    @app.post("/api/system/stop")
    def api_system_stop(body: PinRequest) -> Response:
        if not auth_mgr.is_pin_configured():
            raise HTTPException(status_code=400, detail="PIN is not configured.")
        ok, retry_after, failed_attempts = auth_mgr.verify_pin_with_lockout(body.pin)
        if not ok:
            status_code = 429 if retry_after > 0 else 401
            detail = (
                f"Too many failed attempts. Retry in {retry_after}s."
                if retry_after > 0
                else "Invalid PIN."
            )
            return JSONResponse(
                status_code=status_code,
                content={
                    "detail": detail,
                    "retry_after_seconds": retry_after,
                    "failed_attempts": failed_attempts,
                },
            )

        if on_shutdown_request is not None:
            def _delayed_stop() -> None:
                time.sleep(0.05)
                on_shutdown_request()

            threading.Thread(target=_delayed_stop, name="shutdown-trigger", daemon=True).start()

        return JSONResponse(status_code=200, content={"status": "stopping"})

    return app
