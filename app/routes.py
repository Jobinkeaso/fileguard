"""Core Flask application routes (health, authentication, service overview)."""

from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify, request, session

from app import get_runtime, login_required
from database.models import (
    append_audit_log,
    verify_audit_chain,
    verify_user_credentials,
)

routes_bp = Blueprint("routes", __name__)


@routes_bp.get("/")
def index():
    """Return service metadata and available FileGuard API entrypoints."""
    runtime = get_runtime(current_app)
    watcher_status = runtime.file_watcher.get_status()
    scheduler_status = runtime.verification_scheduler.get_status()
    return jsonify(
        {
            "application": "FileGuard – File Integrity Monitoring System",
            "module": "Module 3 Backend & SQLite Database",
            "status": "running",
            "monitoring_running": watcher_status.running,
            "scheduler_running": scheduler_status.running,
            "endpoints": {
                "health": "/health",
                "login": "/login",
                "logout": "/logout",
                "directories": "/api/directories",
                "files": "/api/files",
                "events": "/api/events",
                "integrity_status": "/api/integrity/status",
                "dashboard_stats": "/api/dashboard/stats",
                "audit_logs": "/api/audit-logs",
            },
        }
    )


@routes_bp.get("/health")
def health_check():
    """Verify database connectivity, audit log chain, and background service state."""
    runtime = get_runtime(current_app)
    audit_chain = verify_audit_chain(runtime.db_path)
    watcher_status = runtime.file_watcher.get_status()
    scheduler_status = runtime.verification_scheduler.get_status()
    return jsonify(
        {
            "status": "ok",
            "database": str(runtime.db_path),
            "audit_chain_valid": audit_chain["valid"],
            "monitoring_running": watcher_status.running,
            "scheduler_running": scheduler_status.running,
        }
    )


@routes_bp.post("/login")
def login():
    """Authenticate a user and establish a Flask session."""
    payload = request.get_json(silent=True) or request.form.to_dict() or {}
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    runtime = get_runtime(current_app)
    user = verify_user_credentials(runtime.db_path, username, password)
    ip_addr = request.remote_addr or ""

    if user is None:
        append_audit_log(
            db_path=runtime.db_path,
            actor_username=username,
            action="login_failed",
            target_type="user",
            target_id=username,
            details=f"Failed authentication attempt for '{username}'.",
            ip_address=ip_addr,
        )
        return jsonify({"error": "Invalid username or password."}), 401

    session.clear()
    session["user_id"] = user["id"]
    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="user_login",
        target_type="user",
        target_id=user["id"],
        details=f"User '{user['username']}' logged in ({user['role']}).",
        ip_address=ip_addr,
    )
    return jsonify({"message": "Login successful.", "user": user})


@routes_bp.post("/logout")
@login_required
def logout():
    """Terminate the current authenticated user session."""
    runtime = get_runtime(current_app)
    user = g.current_user
    append_audit_log(
        db_path=runtime.db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="user_logout",
        target_type="user",
        target_id=user["id"],
        details=f"User '{user['username']}' logged out.",
        ip_address=request.remote_addr or "",
    )
    session.clear()
    return jsonify({"message": "Logged out successfully."})


@routes_bp.get("/me")
@login_required
def current_profile():
    """Return the authenticated user's profile."""
    return jsonify({"user": g.current_user})
