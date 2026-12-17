"""Core Flask application routes (health, HTML/JSON authentication, service overview)."""

from __future__ import annotations

from flask import (
    Blueprint,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from app import get_runtime, login_required
from database.models import verify_audit_chain
from security.authentication import (
    authenticate_user,
    clear_user_session,
    establish_user_session,
    is_safe_redirect_url,
    validate_csrf_token,
)
from security.permissions import get_user_permissions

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
            "module": "Module 3/4 Integrated Backend & Security",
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


@routes_bp.route("/login", methods=["GET", "POST"])
def login():
    """Render login page (GET) or authenticate user via JSON/form POST."""
    next_url = request.args.get("next") or request.form.get("next") or ""
    safe_next = next_url if is_safe_redirect_url(next_url) else ""

    if request.method == "GET":
        if g.get("current_user") is not None:
            return redirect(safe_next or url_for("routes.index"))
        return render_template("auth/login.html", next_url=safe_next)

    is_json = request.is_json
    if is_json:
        payload = request.get_json(silent=True) or {}
    else:
        if not validate_csrf_token():
            return (
                render_template(
                    "auth/login.html",
                    error="Invalid or expired security token. Please try again.",
                    next_url=safe_next,
                ),
                400,
            )
        payload = request.form.to_dict() or {}

    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))

    if not username or not password:
        msg = "Username and password are required."
        if is_json:
            return jsonify({"error": msg}), 400
        return (
            render_template(
                "auth/login.html",
                error=msg,
                username=username,
                next_url=safe_next,
            ),
            400,
        )

    runtime = get_runtime(current_app)
    user = authenticate_user(
        db_path=runtime.db_path,
        username=username,
        password=password,
        ip_address=request.remote_addr or "",
    )
    if user is None:
        msg = "Invalid username or password."
        if is_json:
            return jsonify({"error": msg}), 401
        return (
            render_template(
                "auth/login.html",
                error=msg,
                username=username,
                next_url=safe_next,
            ),
            401,
        )

    establish_user_session(user)
    if is_json:
        return jsonify(
            {
                "message": "Login successful.",
                "user": user,
                "permissions": sorted(get_user_permissions(user)),
            }
        )
    return redirect(safe_next or url_for("routes.index"))


@routes_bp.post("/logout")
@login_required
def logout():
    """Terminate the current authenticated user session."""
    runtime = get_runtime(current_app)
    clear_user_session(
        db_path=runtime.db_path,
        ip_address=request.remote_addr or "",
    )
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"message": "Logged out successfully."})
    return redirect(url_for("routes.login"))


@routes_bp.get("/me")
@login_required
def current_profile():
    """Return the authenticated user's profile and RBAC permissions."""
    user = g.current_user
    return jsonify(
        {
            "user": user,
            "permissions": sorted(get_user_permissions(user)),
        }
    )
