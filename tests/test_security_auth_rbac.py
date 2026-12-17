"""Unit and Flask integration tests for Module 4 (Authentication & RBAC)."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path

import pytest
from flask import jsonify

from app import create_app, get_runtime
from database import init_database
from security import (
    ADMIN_ONLY_PERMISSIONS,
    VIEWER_PERMISSIONS,
    PasswordValidationError,
    Permission,
    PermissionDeniedError,
    Role,
    authenticate_user,
    create_user_by_admin,
    has_all_permissions,
    has_permission,
    hash_password,
    login_required,
    permission_required,
    role_required,
    verify_password,
)


@pytest.fixture()
def secured_app(tmp_path: Path):
    allowed_root = tmp_path / "monitored"
    allowed_root.mkdir()
    db_path = tmp_path / "security_test.db"

    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "ALLOWED_MONITOR_ROOTS": [allowed_root],
            "AUTO_START_MONITORING": False,
            "AUTO_START_SCHEDULER": False,
        }
    )

    @app.get("/test-browser-protected")
    @login_required
    def _browser_protected():
        return "protected-html"

    @app.get("/test-generate-report")
    @permission_required(Permission.GENERATE_REPORTS)
    def _generate_report():
        return jsonify({"ok": True})

    @app.get("/test-download-report")
    @permission_required(Permission.DOWNLOAD_REPORTS)
    def _download_report():
        return jsonify({"ok": True})

    @app.get("/test-admin-role")
    @role_required(Role.ADMIN)
    def _admin_role_only():
        return jsonify({"role": "admin"})

    yield app, db_path, allowed_root
    get_runtime(app).shutdown()


def test_password_manager_never_stores_plaintext_and_enforces_policy() -> None:
    with pytest.raises(PasswordValidationError):
        hash_password("short")
    with pytest.raises(PasswordValidationError):
        hash_password("alllowercaseonly")
    with pytest.raises(PasswordValidationError):
        hash_password("bad\x00Pass123!")

    raw = "CyberDefense!2026"
    pw_hash = hash_password(raw)
    assert pw_hash != raw
    assert raw not in pw_hash
    assert verify_password(raw, pw_hash) is True
    assert verify_password("WrongPass!2026", pw_hash) is False


def test_role_permission_matrix_admin_vs_viewer() -> None:
    admin_user = {"id": 1, "username": "admin", "role": Role.ADMIN, "is_active": 1}
    viewer_user = {"id": 2, "username": "analyst", "role": Role.VIEWER, "is_active": 1}
    inactive_admin = {"id": 3, "username": "disabled", "role": Role.ADMIN, "is_active": 0}

    assert has_all_permissions(admin_user, VIEWER_PERMISSIONS | ADMIN_ONLY_PERMISSIONS)
    assert has_all_permissions(viewer_user, VIEWER_PERMISSIONS)
    for perm in ADMIN_ONLY_PERMISSIONS:
        assert has_permission(viewer_user, perm) is False
        assert has_permission(admin_user, perm) is True

    assert has_permission(inactive_admin, Permission.VIEW_DASHBOARD) is False
    assert has_permission(None, Permission.VIEW_DASHBOARD) is False


def test_admin_controlled_user_creation_and_hashed_db_storage(tmp_path: Path) -> None:
    db_path = tmp_path / "users.db"
    init_database(db_path)

    admin = authenticate_user(db_path, "admin", "FileGuard!Admin2026")
    viewer = authenticate_user(db_path, "analyst", "FileGuard!Viewer2026")
    assert admin is not None and viewer is not None

    with pytest.raises(PermissionDeniedError):
        create_user_by_admin(
            db_path=db_path,
            actor=viewer,
            username="rogue_user",
            email="rogue@fileguard.local",
            password="Valid!Password2026",
            role=Role.ADMIN,
        )

    created = create_user_by_admin(
        db_path=db_path,
        actor=admin,
        username="soc_operator",
        email="soc@fileguard.local",
        password="Soc!Operator2026",
        role=Role.VIEWER,
    )
    assert created["username"] == "soc_operator"
    assert "password_hash" not in created

    # Verify DB never stores plaintext password
    with sqlite3.connect(db_path) as conn:
        stored_hash = conn.execute(
            "SELECT password_hash FROM Users WHERE username = 'soc_operator'"
        ).fetchone()[0]
    assert stored_hash != "Soc!Operator2026"
    assert verify_password("Soc!Operator2026", stored_hash) is True


def test_html_login_csrf_open_redirect_and_session_security(secured_app) -> None:
    app, _, _ = secured_app
    client = app.test_client()

    # Unauthenticated browser request redirects to /login
    unauth = client.get("/test-browser-protected")
    assert unauth.status_code == 302
    assert "/login" in unauth.headers["Location"]

    # Login page renders with CSRF token
    login_page = client.get("/login?next=https://evil.example/phish")
    assert login_page.status_code == 200
    html = login_page.get_data(as_text=True)
    assert "FileGuard FIM" in html
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    csrf_tok = match.group(1)

    # Missing CSRF token on HTML form POST is rejected
    no_csrf = client.post(
        "/login",
        data={"username": "admin", "password": "FileGuard!Admin2026"},
    )
    assert no_csrf.status_code == 400

    # Valid CSRF + unsafe external `next` ignores external URL (open redirect blocked)
    ok_form = client.post(
        "/login",
        data={
            "csrf_token": csrf_tok,
            "username": "admin",
            "password": "FileGuard!Admin2026",
            "next": "https://evil.example/phish",
        },
    )
    assert ok_form.status_code == 302
    assert "evil.example" not in ok_form.headers["Location"]

    # Verify secure session cookie flags
    set_cookie = ok_form.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie

    assert client.get("/test-browser-protected").status_code == 200

    # Logout terminates session
    client.post("/logout")
    assert client.get("/test-browser-protected").status_code == 302


def test_viewer_vs_admin_endpoint_enforcement(secured_app) -> None:
    app, _, allowed_root = secured_app
    sub = allowed_root / "watched"
    sub.mkdir()
    sample = sub / "item.txt"
    sample.write_text("data", encoding="utf-8")

    viewer_client = app.test_client()
    login_v = viewer_client.post(
        "/login",
        json={"username": "analyst", "password": "FileGuard!Viewer2026"},
    )
    assert login_v.status_code == 200
    assert Permission.VIEW_DASHBOARD in login_v.get_json()["permissions"]
    assert Permission.ADD_DIRECTORY not in login_v.get_json()["permissions"]

    # Viewer allowed read/download operations
    assert viewer_client.get("/api/dashboard/stats").status_code == 200
    assert viewer_client.get("/api/files").status_code == 200
    assert viewer_client.get("/api/directories").status_code == 200
    assert viewer_client.get("/api/integrity/status").status_code == 200
    assert viewer_client.get("/api/events").status_code == 200
    assert viewer_client.get("/api/audit-logs").status_code == 200
    assert viewer_client.get("/api/auth/permissions").status_code == 200
    assert viewer_client.get("/test-download-report").status_code == 200

    # Viewer strictly denied all Admin operations
    assert viewer_client.post("/api/directories", json={"path": str(sub)}).status_code == 403
    assert viewer_client.delete("/api/directories/1").status_code == 403
    assert viewer_client.post("/api/baselines/approve", json={"file_path": str(sample)}).status_code == 403
    assert viewer_client.post("/api/integrity/verify").status_code == 403
    assert viewer_client.post("/api/monitoring/start").status_code == 403
    assert viewer_client.post("/api/monitoring/stop").status_code == 403
    assert viewer_client.get("/api/users").status_code == 403
    assert viewer_client.post("/api/users", json={"username": "x"}).status_code == 403
    assert viewer_client.put("/api/settings", json={"k": "v"}).status_code == 403
    assert viewer_client.patch("/api/events/1", json={"status": "resolved"}).status_code == 403
    assert viewer_client.get("/test-generate-report").status_code == 403
    assert viewer_client.get("/test-admin-role").status_code == 403

    # Admin allowed on Admin operations
    admin_client = app.test_client()
    assert (
        admin_client.post(
            "/login",
            json={"username": "admin", "password": "FileGuard!Admin2026"},
        ).status_code
        == 200
    )
    assert admin_client.get("/test-generate-report").status_code == 200
    assert admin_client.get("/test-admin-role").status_code == 200
    assert admin_client.post("/api/directories", json={"path": str(sub)}).status_code == 201
