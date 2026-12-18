"""REST API blueprint for FileGuard Module 3."""

from __future__ import annotations

import sqlite3
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict

from flask import Blueprint, current_app, g, jsonify, request, send_file

from app import get_runtime
from app.routes import current_profile, login, logout
from database.models import (
    add_monitored_directory,
    append_audit_log,
    delete_security_event,
    get_all_settings,
    get_dashboard_statistics,
    get_integrity_status_summary,
    get_monitored_directory,
    get_monitored_file,
    get_security_event,
    list_audit_logs,
    list_baselines,
    list_monitored_directories,
    list_monitored_files,
    list_security_events,
    list_users,
    remove_monitored_directory,
    set_setting,
    update_monitored_directory,
    update_security_event_status,
    update_user,
    verify_audit_chain,
)
from integrity.baseline_manager import ActorContext, AuthorizationError
from integrity.hash_engine import HashingError
from modules.statistics import collect_dashboard_statistics
from monitoring.directory_monitor import PathValidationError
from security.authentication import create_user_by_admin
from security.authorization import (
    PermissionDeniedError,
    login_required,
    permission_required,
)
from security.permissions import Permission, get_user_permissions

api_bp = Blueprint("api", __name__)


def _parse_int_arg(name: str, default: int, minimum: int = 0, maximum: int = 1000) -> int:
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    try:
        val = int(raw)
    except ValueError:
        raise ValueError(f"Query parameter '{name}' must be an integer.")
    return max(minimum, min(val, maximum))


def _actor_from_user(user: Dict[str, Any]) -> ActorContext:
    return ActorContext(username=user["username"], role=user["role"])


# ---------------------------------------------------------------------------
# Auth aliases under /api/auth/*
# ---------------------------------------------------------------------------

api_bp.add_url_rule("/auth/login", view_func=login, methods=["POST"])
api_bp.add_url_rule("/auth/logout", view_func=logout, methods=["POST"])
api_bp.add_url_rule("/auth/me", view_func=current_profile, methods=["GET"])


@api_bp.get("/auth/permissions")
@login_required
def api_auth_permissions():
    """Return the authenticated user's role and RBAC permission set."""
    user = g.current_user
    return jsonify(
        {
            "role": user["role"],
            "permissions": sorted(get_user_permissions(user)),
        }
    )


# ---------------------------------------------------------------------------
# Monitored Directories API
# ---------------------------------------------------------------------------


@api_bp.get("/directories")
@permission_required(Permission.VIEW_DIRECTORIES)
def api_list_directories():
    """Retrieve monitored directories with optional active/search filters."""
    runtime = get_runtime(current_app)
    active_raw = request.args.get("active_only")
    active_only = None
    if active_raw is not None and active_raw != "":
        active_only = active_raw.strip().lower() in {"1", "true", "yes"}
    search = request.args.get("search", "")
    dirs = list_monitored_directories(
        runtime.db_path, active_only=active_only, search=search
    )
    return jsonify({"directories": dirs, "count": len(dirs)})


@api_bp.post("/directories")
@permission_required(Permission.ADD_DIRECTORY)
def api_add_directory():
    """Validate and register an authorized directory for monitoring (Admin only)."""
    payload = request.get_json(silent=True) or {}
    raw_path = str(payload.get("path", "")).strip()
    label = str(payload.get("label", "")).strip()
    recursive = bool(payload.get("recursive", True))
    baseline_existing = bool(payload.get("baseline_existing", True))

    if not raw_path:
        return jsonify({"error": "Field 'path' is required."}), 400

    runtime = get_runtime(current_app)
    user = g.current_user

    try:
        target = runtime.file_watcher.add_directory(raw_path, recursive=recursive)
    except PathValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    try:
        dir_row = add_monitored_directory(
            db_path=runtime.db_path,
            path=target.path,
            label=label,
            recursive=recursive,
            added_by=user["id"],
        )
    except sqlite3.IntegrityError:
        return jsonify({"error": f"Directory '{target.path}' is already monitored."}), 409

    baselined_count = 0
    baseline_errors = []
    if baseline_existing:
        created, errs = runtime.baseline_manager.initialize_baselines(
            [target.path],
            actor=_actor_from_user(user),
            recursive=recursive,
            notes=f"Initial baseline for directory '{dir_row['label']}'",
        )
        baselined_count = len(created)
        baseline_errors = [{"path": p, "error": str(e)} for p, e in errs]

    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="directory_added",
        target_type="monitored_directory",
        target_id=dir_row["id"],
        details=(
            f"Added directory '{target.path}' (recursive={recursive}, "
            f"baselined_files={baselined_count})."
        ),
        ip_address=request.remote_addr or "",
    )
    return (
        jsonify(
            {
                "directory": dir_row,
                "baselined_files": baselined_count,
                "baseline_errors": baseline_errors,
            }
        ),
        201,
    )


@api_bp.patch("/directories/<int:directory_id>")
@permission_required(Permission.ADD_DIRECTORY)
def api_update_directory(directory_id: int):
    """Update monitored directory metadata or active status (Admin only)."""
    runtime = get_runtime(current_app)
    existing = get_monitored_directory(runtime.db_path, directory_id)
    if not existing:
        return jsonify({"error": "Monitored directory not found."}), 404

    payload = request.get_json(silent=True) or {}
    label = payload.get("label")
    recursive = payload.get("recursive")
    is_active = payload.get("is_active")

    updated = update_monitored_directory(
        runtime.db_path,
        directory_id=directory_id,
        label=str(label) if label is not None else None,
        recursive=bool(recursive) if recursive is not None else None,
        is_active=bool(is_active) if is_active is not None else None,
    )

    if updated is not None:
        if updated["is_active"]:
            try:
                runtime.file_watcher.add_directory(
                    updated["path"], recursive=bool(updated["recursive"])
                )
            except PathValidationError:
                pass
        else:
            runtime.file_watcher.remove_target(updated["path"])

        user = g.current_user
        append_audit_log(
            db_path=runtime.db_path,
            actor_id=user["id"],
            actor_username=user["username"],
            action="directory_updated",
            target_type="monitored_directory",
            target_id=directory_id,
            details=f"Updated directory '{updated['path']}' (active={updated['is_active']}, recursive={updated['recursive']}).",
            ip_address=request.remote_addr or "",
        )
    return jsonify({"directory": updated})


@api_bp.delete("/directories/<int:directory_id>")
@permission_required(Permission.REMOVE_DIRECTORY)
def api_remove_directory(directory_id: int):
    """Remove a monitored directory from Watchdog and SQLite (Admin only)."""
    runtime = get_runtime(current_app)
    existing = get_monitored_directory(runtime.db_path, directory_id)
    if not existing:
        return jsonify({"error": "Monitored directory not found."}), 404

    runtime.file_watcher.remove_target(existing["path"])
    removed = remove_monitored_directory(runtime.db_path, directory_id)
    if not removed:
        return jsonify({"error": "Monitored directory not found."}), 404

    user = g.current_user
    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="directory_removed",
        target_type="monitored_directory",
        target_id=directory_id,
        details=f"Removed monitored directory '{existing['path']}'.",
        ip_address=request.remote_addr or "",
    )
    return jsonify({"message": "Monitored directory removed.", "id": directory_id})


# ---------------------------------------------------------------------------
# Monitored Files API
# ---------------------------------------------------------------------------


@api_bp.get("/files")
@permission_required(Permission.VIEW_MONITORED_FILES)
def api_list_files():
    """Retrieve monitored files with status, directory, and search filtering."""
    runtime = get_runtime(current_app)
    try:
        limit = _parse_int_arg("limit", 200, minimum=1, maximum=1000)
        offset = _parse_int_arg("offset", 0, minimum=0, maximum=100000)
        dir_raw = request.args.get("directory_id")
        directory_id = int(dir_raw) if dir_raw else None
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    status = request.args.get("status", "")
    search = request.args.get("search", "")
    files = list_monitored_files(
        runtime.db_path,
        integrity_status=status,
        directory_id=directory_id,
        search=search,
        limit=limit,
        offset=offset,
    )
    return jsonify({"files": files, "count": len(files)})


@api_bp.get("/files/<int:file_id>")
@permission_required(Permission.VIEW_MONITORED_FILES)
def api_get_file(file_id: int):
    """Retrieve details for a single monitored file including baseline history."""
    runtime = get_runtime(current_app)
    record = get_monitored_file(runtime.db_path, file_id)
    if not record:
        return jsonify({"error": "Monitored file not found."}), 404
    history = [
        b.to_dict()
        for b in runtime.baseline_store.get_baseline_history(record["file_path"])
    ]
    return jsonify({"file": record, "baseline_history": history})


# ---------------------------------------------------------------------------
# Security Events API
# ---------------------------------------------------------------------------


@api_bp.get("/events")
@permission_required(Permission.VIEW_SECURITY_ALERTS)
def api_list_events():
    """Retrieve security events filtered by severity, status, event_type, and search."""
    runtime = get_runtime(current_app)
    try:
        limit = _parse_int_arg("limit", 100, minimum=1, maximum=1000)
        offset = _parse_int_arg("offset", 0, minimum=0, maximum=100000)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    events = list_security_events(
        runtime.db_path,
        severity=request.args.get("severity", ""),
        status=request.args.get("status", ""),
        event_type=request.args.get("event_type", ""),
        search=request.args.get("search", ""),
        limit=limit,
        offset=offset,
    )
    return jsonify({"events": events, "count": len(events)})


@api_bp.get("/events/summary")
@permission_required(Permission.VIEW_SECURITY_ALERTS)
def api_events_summary():
    """Return alert severity/status summary counts for Member 6 dashboard."""
    runtime = get_runtime(current_app)
    return jsonify(runtime.alert_history.get_alert_summary(actor=g.current_user))


@api_bp.get("/events/<int:event_id>")
@permission_required(Permission.VIEW_SECURITY_ALERTS)
def api_get_event(event_id: int):
    """Retrieve a single security event by ID."""
    runtime = get_runtime(current_app)
    event = get_security_event(runtime.db_path, event_id)
    if not event:
        return jsonify({"error": "Security event not found."}), 404
    return jsonify({"event": event})


@api_bp.patch("/events/<int:event_id>")
@permission_required(Permission.MANAGE_ALERTS)
def api_update_event(event_id: int):
    """Acknowledge or resolve a security event (Admin only)."""
    payload = request.get_json(silent=True) or {}
    new_status = str(payload.get("status", "")).strip().lower()
    if not new_status:
        return jsonify({"error": "Field 'status' is required."}), 400

    runtime = get_runtime(current_app)
    user = g.current_user
    try:
        updated = update_security_event_status(
            runtime.db_path,
            event_id=event_id,
            new_status=new_status,
            resolved_by=user["id"],
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    if not updated:
        return jsonify({"error": "Security event not found."}), 404

    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="security_event_updated",
        target_type="security_event",
        target_id=event_id,
        details=f"Security event #{event_id} marked '{new_status}'.",
        ip_address=request.remote_addr or "",
    )
    return jsonify({"event": updated})


@api_bp.delete("/events/<int:event_id>")
@permission_required(Permission.MANAGE_ALERTS)
def api_delete_event(event_id: int):
    """Delete an authorized security event record (Admin only)."""
    runtime = get_runtime(current_app)
    if not delete_security_event(runtime.db_path, event_id):
        return jsonify({"error": "Security event not found."}), 404

    user = g.current_user
    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="security_event_deleted",
        target_type="security_event",
        target_id=event_id,
        details=f"Deleted security event #{event_id}.",
        ip_address=request.remote_addr or "",
    )
    return jsonify({"message": "Security event deleted.", "id": event_id})


# ---------------------------------------------------------------------------
# Integrity Status, Verification & Baselines API
# ---------------------------------------------------------------------------


@api_bp.get("/integrity/status")
@permission_required(Permission.VIEW_INTEGRITY_STATUS)
def api_integrity_status():
    """Retrieve overall integrity summary plus monitoring and scheduler status."""
    runtime = get_runtime(current_app)
    summary = get_integrity_status_summary(runtime.db_path)
    summary["watcher"] = asdict(runtime.file_watcher.get_status())
    summary["scheduler"] = asdict(runtime.verification_scheduler.get_status())
    return jsonify(summary)


@api_bp.post("/integrity/verify")
@permission_required(Permission.RUN_VERIFICATION)
def api_run_verification():
    """Trigger an immediate SHA-256 verification scan across all monitored targets (Admin only)."""
    runtime = get_runtime(current_app)
    user = g.current_user
    summary = runtime.verification_scheduler.run_now()

    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="integrity_scan_executed",
        target_type="system",
        target_id="verification",
        details=(
            f"Manual scan checked {summary.total_checked} files: "
            f"{summary.verified} verified, {summary.violations} violations, "
            f"{summary.missing} missing, {summary.unbaselined} unbaselined."
        ),
        ip_address=request.remote_addr or "",
    )
    return jsonify(
        {
            "verification_time": summary.verification_time,
            "total_checked": summary.total_checked,
            "verified": summary.verified,
            "violations": summary.violations,
            "missing": summary.missing,
            "unbaselined": summary.unbaselined,
            "access_errors": summary.access_errors,
            "results": summary.to_dicts(),
        }
    )


@api_bp.get("/baselines")
@permission_required(Permission.VIEW_INTEGRITY_STATUS)
def api_list_baselines():
    """List current or historical trusted SHA-256 baselines."""
    runtime = get_runtime(current_app)
    current_only = request.args.get("current_only", "true").lower() in {"1", "true", "yes"}
    file_path = request.args.get("file_path", "").strip()
    if file_path:
        try:
            history = runtime.baseline_manager.get_baseline_history(file_path)
        except PathValidationError as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify({"baselines": [b.to_dict() for b in history], "count": len(history)})

    rows = list_baselines(
        runtime.db_path,
        current_only=current_only,
        search=request.args.get("search", ""),
    )
    return jsonify({"baselines": rows, "count": len(rows)})


@api_bp.post("/baselines/approve")
@permission_required(Permission.APPROVE_BASELINES)
def api_approve_baseline():
    """Explicitly approve a file's current state as its new trusted baseline (Admin only)."""
    payload = request.get_json(silent=True) or {}
    raw_path = str(payload.get("file_path", "")).strip()
    file_id = payload.get("file_id")
    notes = str(payload.get("notes", "Approved by administrator")).strip()

    runtime = get_runtime(current_app)
    if not raw_path and file_id is not None:
        try:
            file_row = get_monitored_file(runtime.db_path, int(file_id))
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid 'file_id'."}), 400
        if not file_row:
            return jsonify({"error": "Monitored file not found."}), 404
        raw_path = file_row["file_path"]

    if not raw_path:
        return jsonify({"error": "Field 'file_path' or 'file_id' is required."}), 400

    user = g.current_user
    try:
        approved = runtime.baseline_manager.approve_baseline_change(
            raw_path,
            actor=_actor_from_user(user),
            notes=notes,
        )
    except AuthorizationError as exc:
        runtime.alert_manager.record_unauthorized_baseline_attempt(
            actor_username=user.get("username", "unknown"),
            file_path=raw_path,
            details=str(exc),
            actor_id=user.get("id"),
            ip_address=request.remote_addr or "",
        )
        return jsonify({"error": str(exc)}), 403
    except (PathValidationError, HashingError) as exc:
        return jsonify({"error": str(exc)}), 400

    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="baseline_approved",
        target_type="file_baseline",
        target_id=approved.baseline_id,
        details=(
            f"Approved baseline v{approved.version} for '{approved.file_path}' "
            f"(SHA-256: {approved.sha256_hash[:16]}...)."
        ),
        ip_address=request.remote_addr or "",
    )
    return jsonify({"baseline": approved.to_dict()})


# ---------------------------------------------------------------------------
# Dashboard Statistics API
# ---------------------------------------------------------------------------


@api_bp.get("/dashboard/stats")
@permission_required(Permission.VIEW_DASHBOARD)
def api_dashboard_stats():
    """Retrieve aggregated dashboard statistics, Chart.js datasets, monitoring state, and audit status."""
    runtime = get_runtime(current_app)
    stats = get_dashboard_statistics(runtime.db_path)
    analytics = collect_dashboard_statistics(runtime)
    stats["kpis"] = analytics["kpis"]
    stats["charts"] = analytics["charts"]
    stats["watcher"] = analytics["watcher"]
    stats["scheduler"] = analytics["scheduler"]
    stats["audit_chain"] = analytics["audit_chain"]
    return jsonify(stats)


# ---------------------------------------------------------------------------
# Audit Logs API
# ---------------------------------------------------------------------------


@api_bp.get("/audit-logs")
@permission_required(Permission.VIEW_ACTIVITY_LOGS)
def api_list_audit_logs():
    """Retrieve hash-chained audit logs with search/action/actor filters."""
    runtime = get_runtime(current_app)
    try:
        limit = _parse_int_arg("limit", 100, minimum=1, maximum=1000)
        offset = _parse_int_arg("offset", 0, minimum=0, maximum=100000)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    logs = list_audit_logs(
        runtime.db_path,
        search=request.args.get("search", ""),
        action=request.args.get("action", ""),
        actor=request.args.get("actor", ""),
        limit=limit,
        offset=offset,
    )
    chain = verify_audit_chain(runtime.db_path)
    return jsonify({"audit_logs": logs, "count": len(logs), "chain_verification": chain})


@api_bp.get("/audit-logs/verify")
@permission_required(Permission.VIEW_ACTIVITY_LOGS)
def api_verify_audit_logs():
    """Verify the SHA-256 hash chain across all Audit_Logs records."""
    runtime = get_runtime(current_app)
    return jsonify(runtime.audit_verifier.verify().to_dict())


@api_bp.post("/notifications/test")
@permission_required(Permission.CHANGE_SETTINGS)
def api_test_notifications():
    """Send a test SMTP alert email using environment-configured credentials (Admin only)."""
    payload = request.get_json(silent=True) or {}
    recipient = payload.get("recipient")
    recipients = [str(recipient).strip()] if recipient else None
    runtime = get_runtime(current_app)
    result = runtime.email_service.send_test_notification(recipient_override=recipients)
    status_code = 200 if result.sent else 400
    return (
        jsonify(
            {
                "sent": result.sent,
                "status": result.status,
                "error": result.error,
            }
        ),
        status_code,
    )


# ---------------------------------------------------------------------------
# PDF Reports API (Module 6)
# ---------------------------------------------------------------------------


@api_bp.get("/reports")
@permission_required(Permission.DOWNLOAD_REPORTS)
def api_list_reports():
    """List generated PDF security reports."""
    runtime = get_runtime(current_app)
    reports = runtime.report_generator.list_reports()
    return jsonify({"reports": reports, "count": len(reports)})


@api_bp.post("/reports/generate")
@permission_required(Permission.GENERATE_REPORTS)
def api_generate_report():
    """Generate a new ReportLab PDF security assessment report (Admin only)."""
    payload = request.get_json(silent=True) or {}
    title = str(
        payload.get("title") or "FileGuard – File Integrity Security Assessment Report"
    ).strip()
    runtime = get_runtime(current_app)
    user = g.current_user
    report = runtime.report_generator.generate_pdf_report(
        generated_by=user["username"],
        monitoring_running=runtime.file_watcher.get_status().running,
        title=title,
    )
    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="report_generated",
        target_type="pdf_report",
        target_id=report.report_id,
        details=f"Generated PDF security report '{report.filename}' ({report.size_bytes} bytes).",
        ip_address=request.remote_addr or "",
    )
    return jsonify({"report": report.to_dict()}), 201


@api_bp.get("/reports/download/<path:filename>")
@permission_required(Permission.DOWNLOAD_REPORTS)
def api_download_report(filename: str):
    """Safely download a generated PDF security report."""
    runtime = get_runtime(current_app)
    try:
        file_path = runtime.report_generator.get_report_path(filename)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 404

    return send_file(
        file_path,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=file_path.name,
    )


# ---------------------------------------------------------------------------
# Monitoring Service Control API
# ---------------------------------------------------------------------------


@api_bp.get("/monitoring/status")
@permission_required(Permission.VIEW_INTEGRITY_STATUS)
def api_monitoring_status():
    runtime = get_runtime(current_app)
    return jsonify(
        {
            "watcher": asdict(runtime.file_watcher.get_status()),
            "scheduler": asdict(runtime.verification_scheduler.get_status()),
        }
    )


@api_bp.post("/monitoring/start")
@permission_required(Permission.CONTROL_MONITORING)
def api_monitoring_start():
    runtime = get_runtime(current_app)
    started = runtime.file_watcher.start()
    runtime.verification_scheduler.start()
    user = g.current_user
    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="monitoring_started",
        target_type="service",
        target_id="file_watcher",
        details=f"Started Watchdog monitoring and scheduler (ok={started}).",
        ip_address=request.remote_addr or "",
    )
    return jsonify({"started": started, "watcher": asdict(runtime.file_watcher.get_status())})


@api_bp.post("/monitoring/stop")
@permission_required(Permission.CONTROL_MONITORING)
def api_monitoring_stop():
    runtime = get_runtime(current_app)
    runtime.verification_scheduler.stop()
    runtime.file_watcher.stop()
    user = g.current_user
    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="monitoring_stopped",
        target_type="service",
        target_id="file_watcher",
        details="Stopped Watchdog monitoring and verification scheduler.",
        ip_address=request.remote_addr or "",
    )
    return jsonify({"stopped": True, "watcher": asdict(runtime.file_watcher.get_status())})


# ---------------------------------------------------------------------------
# Users & Application Settings API
# ---------------------------------------------------------------------------


@api_bp.get("/users")
@permission_required(Permission.MANAGE_USERS)
def api_list_users():
    runtime = get_runtime(current_app)
    users = list_users(
        runtime.db_path,
        role=request.args.get("role", ""),
        search=request.args.get("search", ""),
    )
    return jsonify({"users": users, "count": len(users)})


@api_bp.post("/users")
@permission_required(Permission.MANAGE_USERS)
def api_create_user():
    payload = request.get_json(silent=True) or {}
    runtime = get_runtime(current_app)
    actor = g.current_user
    try:
        created = create_user_by_admin(
            db_path=runtime.db_path,
            actor=actor,
            username=str(payload.get("username", "")),
            email=str(payload.get("email", "")),
            password=str(payload.get("password", "")),
            role=str(payload.get("role", "viewer")),
            ip_address=request.remote_addr or "",
        )
    except PermissionDeniedError as exc:
        return jsonify({"error": str(exc)}), 403
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username or email already exists."}), 409

    return jsonify({"user": created}), 201


@api_bp.patch("/users/<int:user_id>")
@permission_required(Permission.MANAGE_USERS)
def api_update_user(user_id: int):
    payload = request.get_json(silent=True) or {}
    runtime = get_runtime(current_app)
    try:
        updated = update_user(
            runtime.db_path,
            user_id=user_id,
            role=payload.get("role"),
            is_active=payload.get("is_active"),
            email=payload.get("email"),
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    if not updated:
        return jsonify({"error": "User not found."}), 404

    actor = g.current_user
    append_audit_log(
        db_path=runtime.db_path,
        actor_id=actor["id"],
        actor_username=actor["username"],
        action="user_updated",
        target_type="user",
        target_id=user_id,
        details=f"Updated user '{updated['username']}' (role={updated['role']}, active={updated['is_active']}).",
        ip_address=request.remote_addr or "",
    )
    return jsonify({"user": updated})


@api_bp.get("/settings")
@permission_required(Permission.VIEW_DASHBOARD)
def api_get_settings():
    runtime = get_runtime(current_app)
    return jsonify({"settings": get_all_settings(runtime.db_path)})


@api_bp.put("/settings")
@permission_required(Permission.CHANGE_SETTINGS)
def api_update_settings():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict) or not payload:
        return jsonify({"error": "JSON object of key/value settings is required."}), 400

    runtime = get_runtime(current_app)
    user = g.current_user
    updated: Dict[str, Any] = {}
    for key, value in payload.items():
        try:
            updated[key] = set_setting(
                runtime.db_path,
                key=str(key),
                value=str(value),
                updated_by=user["id"],
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    if "verification_interval_seconds" in payload:
        try:
            runtime.verification_scheduler.set_interval(
                float(payload["verification_interval_seconds"])
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="settings_updated",
        target_type="application_settings",
        target_id=",".join(sorted(updated.keys())),
        details=f"Updated settings: {', '.join(sorted(updated.keys()))}.",
        ip_address=request.remote_addr or "",
    )
    return jsonify({"settings": updated})
