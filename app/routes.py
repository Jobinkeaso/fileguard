"""Flask web dashboard views, authentication routes, and service endpoints."""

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
from database.models import (
    get_all_settings,
    get_integrity_status_summary,
    list_monitored_directories,
    list_monitored_files,
    list_users,
    verify_audit_chain,
)
from modules.statistics import collect_dashboard_statistics
from security.authentication import (
    authenticate_user,
    clear_user_session,
    establish_user_session,
    is_safe_redirect_url,
    validate_csrf_token,
)
from security.authorization import permission_required
from security.permissions import Permission, get_user_permissions

routes_bp = Blueprint("routes", __name__)


@routes_bp.get("/")
def index():
    """Redirect browser sessions to dashboard/login; return JSON overview for API clients."""
    if request.accept_mimetypes.accept_html and not request.is_json:
        if g.get("current_user") is not None:
            return redirect(url_for("routes.dashboard"))
        return redirect(url_for("routes.login"))

    runtime = get_runtime(current_app)
    watcher_status = runtime.file_watcher.get_status()
    scheduler_status = runtime.verification_scheduler.get_status()
    return jsonify(
        {
            "application": "FileGuard – File Integrity Monitoring System",
            "module": "Module 1-6 Integrated FileGuard Application",
            "status": "running",
            "monitoring_running": watcher_status.running,
            "scheduler_running": scheduler_status.running,
            "endpoints": {
                "dashboard": "/dashboard",
                "health": "/health",
                "login": "/login",
                "logout": "/logout",
                "directories": "/api/directories",
                "files": "/api/files",
                "events": "/api/events",
                "integrity_status": "/api/integrity/status",
                "dashboard_stats": "/api/dashboard/stats",
                "audit_logs": "/api/audit-logs",
                "reports": "/api/reports",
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
            return redirect(safe_next or url_for("routes.dashboard"))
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
    return redirect(safe_next or url_for("routes.dashboard"))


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


# ---------------------------------------------------------------------------
# Sidebar Dashboard & Operational Views (RBAC-Protected)
# ---------------------------------------------------------------------------


@routes_bp.get("/dashboard")
@permission_required(Permission.VIEW_DASHBOARD)
def dashboard():
    runtime = get_runtime(current_app)
    stats = collect_dashboard_statistics(runtime)
    return render_template("dashboard.html", active_page="dashboard", stats=stats)


@routes_bp.get("/monitoring")
@permission_required(Permission.VIEW_MONITORED_FILES)
def file_monitoring_page():
    runtime = get_runtime(current_app)
    search = request.args.get("search", "")
    status = request.args.get("status", "")
    dir_raw = request.args.get("directory_id", "")
    directory_id = int(dir_raw) if dir_raw.isdigit() else None
    files = list_monitored_files(
        runtime.db_path,
        integrity_status=status,
        directory_id=directory_id,
        search=search,
    )
    directories = list_monitored_directories(runtime.db_path)
    return render_template(
        "monitoring.html",
        active_page="monitoring",
        files=files,
        directories=directories,
        search=search,
        selected_status=status,
        selected_dir=directory_id,
    )


@routes_bp.get("/directories")
@permission_required(Permission.VIEW_DIRECTORIES)
def directories_page():
    runtime = get_runtime(current_app)
    directories = list_monitored_directories(runtime.db_path)
    return render_template(
        "directories.html",
        active_page="directories",
        directories=directories,
        allowed_roots=[str(r) for r in runtime.config.ALLOWED_MONITOR_ROOTS],
    )


@routes_bp.get("/alerts")
@permission_required(Permission.VIEW_SECURITY_ALERTS)
def alerts_page():
    runtime = get_runtime(current_app)
    events = runtime.alert_history.list_alerts(
        severity=request.args.get("severity", ""),
        status=request.args.get("status", ""),
        search=request.args.get("search", ""),
        actor=g.current_user,
    )
    return render_template("alerts.html", active_page="alerts", events=events)


@routes_bp.get("/integrity")
@permission_required(Permission.VIEW_INTEGRITY_STATUS)
def integrity_page():
    runtime = get_runtime(current_app)
    summary = get_integrity_status_summary(runtime.db_path)
    files = list_monitored_files(runtime.db_path, limit=250)
    return render_template(
        "integrity.html",
        active_page="integrity",
        summary=summary,
        files=files,
    )


@routes_bp.get("/activity-logs")
@permission_required(Permission.VIEW_ACTIVITY_LOGS)
def activity_logs_page():
    runtime = get_runtime(current_app)
    logs = runtime.audit_logger.list_records(
        search=request.args.get("search", ""),
        action=request.args.get("action", ""),
        viewer_actor=g.current_user,
    )
    chain = runtime.audit_verifier.verify()
    return render_template(
        "activity_logs.html",
        active_page="activity_logs",
        logs=[r.to_dict() | {"id": r.log_id, "created_at": r.timestamp, "actor_username": r.username, "action": r.activity, "record_hash": r.current_hash} for r in logs],
        chain=chain.to_dict(),
    )


@routes_bp.get("/reports")
@permission_required(Permission.DOWNLOAD_REPORTS)
def reports_page():
    runtime = get_runtime(current_app)
    reports = runtime.report_generator.list_reports()
    return render_template("reports.html", active_page="reports", reports=reports)


@routes_bp.get("/users")
@permission_required(Permission.MANAGE_USERS)
def users_page():
    runtime = get_runtime(current_app)
    users = list_users(runtime.db_path)
    return render_template("users.html", active_page="users", users=users)


@routes_bp.get("/settings")
@permission_required(Permission.VIEW_DASHBOARD)
def settings_page():
    runtime = get_runtime(current_app)
    settings = get_all_settings(runtime.db_path)
    return render_template(
        "settings.html",
        active_page="settings",
        settings=settings,
        smtp=runtime.email_service.config,
    )
