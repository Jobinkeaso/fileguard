"""Authentication service, session hardening, and admin-controlled user creation."""

from __future__ import annotations

import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urljoin, urlparse

from flask import Flask, g, request, session

from database.db import execute_write, query_one
from database.models import append_audit_log, get_user_by_id
from security.authorization import PermissionDeniedError, can_access
from security.password_manager import (
    PasswordValidationError,
    hash_password,
    verify_password,
)
from security.permissions import (
    Permission,
    Role,
    get_user_permissions,
    has_permission,
    normalize_role,
)

MAX_USERNAME_LENGTH = 64
MIN_USERNAME_LENGTH = 3
DEFAULT_SESSION_LIFETIME_SECONDS = 8 * 3600


class AuthenticationError(ValueError):
    """Raised on invalid login inputs or failed authentication."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def validate_login_input(username: Any, password: Any) -> Tuple[str, str]:
    """Validate and sanitize login username/password inputs before DB lookup."""
    if not isinstance(username, str) or not isinstance(password, str):
        raise AuthenticationError("Username and password must be strings.")

    clean_user = username.strip()
    if not clean_user or not password:
        raise AuthenticationError("Username and password are required.")
    if "\x00" in clean_user or "\x00" in password:
        raise AuthenticationError("Invalid characters in credentials.")
    if len(clean_user) > MAX_USERNAME_LENGTH or len(password) > 128:
        raise AuthenticationError("Credentials exceed maximum allowed length.")
    return clean_user, password


def is_safe_redirect_url(target: Optional[str]) -> bool:
    """Prevent open-redirect attacks by allowing only same-origin relative URLs."""
    if not target or not isinstance(target, str):
        return False
    cleaned = target.strip()
    if not cleaned or cleaned.startswith("//") or "\\" in cleaned:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, cleaned))
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc


def get_csrf_token() -> str:
    """Return or generate a cryptographically random per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_token(provided_token: Optional[str] = None) -> bool:
    """Verify submitted CSRF token against the session token in constant time."""
    expected = session.get("_csrf_token")
    if not expected:
        return False
    provided = (
        provided_token
        if provided_token is not None
        else (request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", ""))
    )
    return bool(provided) and secrets.compare_digest(str(expected), str(provided))


def authenticate_user(
    db_path: str | Path,
    username: str,
    password: str,
    ip_address: str = "",
) -> Optional[Dict[str, Any]]:
    """
    Authenticate a user against Member 3's Users table using salted hash verification.

    Updates last_login_at and records Audit_Logs for both successes and failures.
    """
    try:
        clean_user, clean_pw = validate_login_input(username, password)
    except AuthenticationError:
        return None

    row = query_one(db_path, "SELECT * FROM Users WHERE username = ?", (clean_user,))
    if not row or not row["is_active"]:
        append_audit_log(
            db_path=db_path,
            actor_username=clean_user,
            action="login_failed",
            target_type="user",
            target_id=clean_user,
            details=f"Failed login attempt for unknown or inactive account '{clean_user}'.",
            ip_address=ip_address,
        )
        return None

    if not verify_password(clean_pw, row["password_hash"]):
        append_audit_log(
            db_path=db_path,
            actor_id=int(row["id"]),
            actor_username=row["username"],
            action="login_failed",
            target_type="user",
            target_id=row["id"],
            details=f"Invalid password supplied for '{row['username']}'.",
            ip_address=ip_address,
        )
        return None

    now = _utc_now_iso()
    execute_write(
        db_path,
        "UPDATE Users SET last_login_at = ?, updated_at = ? WHERE id = ?",
        (now, now, row["id"]),
    )
    user = get_user_by_id(db_path, int(row["id"]))
    if user is None:
        return None

    append_audit_log(
        db_path=db_path,
        actor_id=user["id"],
        actor_username=user["username"],
        action="user_login",
        target_type="user",
        target_id=user["id"],
        details=f"User '{user['username']}' logged in ({user['role']}).",
        ip_address=ip_address,
    )
    return user


def create_user_by_admin(
    db_path: str | Path,
    actor: Optional[Dict[str, Any]],
    username: str,
    email: str,
    password: str,
    role: str = Role.VIEWER,
    ip_address: str = "",
) -> Dict[str, Any]:
    """
    Administrator-controlled user creation integrated with Member 3's Users table.

    Enforces Permission.MANAGE_USERS, password strength policy, and hashed storage.
    """
    if not actor or not has_permission(actor, Permission.MANAGE_USERS):
        raise PermissionDeniedError(
            "Only administrators are permitted to create user accounts."
        )

    clean_user = str(username or "").strip()
    clean_email = str(email or "").strip()
    clean_role = normalize_role(role)

    if len(clean_user) < MIN_USERNAME_LENGTH or len(clean_user) > MAX_USERNAME_LENGTH:
        raise ValueError(
            f"Username must be between {MIN_USERNAME_LENGTH} and {MAX_USERNAME_LENGTH} characters."
        )
    if "\x00" in clean_user or "\x00" in clean_email:
        raise ValueError("Invalid characters in user profile.")
    if "@" not in clean_email or "." not in clean_email.split("@")[-1]:
        raise ValueError("A valid email address is required.")
    if clean_role not in Role.ALL:
        raise ValueError(f"Role must be one of {sorted(Role.ALL)}.")

    # Enforce password policy and hash password before DB insert
    pw_hash = hash_password(password, enforce_policy=True)
    now = _utc_now_iso()

    user_id = execute_write(
        db_path,
        """
        INSERT INTO Users (username, email, password_hash, role, is_active, created_at, updated_at)
        VALUES (?, ?, ?, ?, 1, ?, ?)
        """,
        (clean_user, clean_email, pw_hash, clean_role, now, now),
    )
    created = get_user_by_id(db_path, user_id)
    assert created is not None

    append_audit_log(
        db_path=db_path,
        actor_id=actor.get("id"),
        actor_username=actor.get("username", "admin"),
        action="user_created",
        target_type="user",
        target_id=created["id"],
        details=f"Admin '{actor.get('username')}' created user '{clean_user}' ({clean_role}).",
        ip_address=ip_address,
    )
    return created


def establish_user_session(user: Dict[str, Any]) -> None:
    """Reset session state (anti-fixation) and store authenticated user claims."""
    csrf = session.get("_csrf_token")
    session.clear()
    now_ts = int(time.time())
    session["user_id"] = int(user["id"])
    session["user_role"] = normalize_role(user.get("role"))
    session["_session_created_at"] = now_ts
    session["_last_active_at"] = now_ts
    session["_csrf_token"] = csrf or secrets.token_urlsafe(32)
    session.permanent = True


def clear_user_session(
    db_path: Optional[str | Path] = None,
    ip_address: str = "",
) -> None:
    """Audit logout (if user active) and clear all session data."""
    user = g.get("current_user")
    if db_path is not None and user is not None:
        append_audit_log(
            db_path=db_path,
            actor_id=user.get("id"),
            actor_username=user.get("username", "unknown"),
            action="user_logout",
            target_type="user",
            target_id=user.get("id", ""),
            details=f"User '{user.get('username')}' logged out.",
            ip_address=ip_address,
        )
    session.clear()
    g.current_user = None
    g.user_permissions = frozenset()


def load_authenticated_user(
    db_path: str | Path,
    max_idle_seconds: int = DEFAULT_SESSION_LIFETIME_SECONDS,
) -> Optional[Dict[str, Any]]:
    """
    Validate active session, check idle timeout, and load user from Users table.

    Populates `g.current_user` and `g.user_permissions`.
    """
    user_id = session.get("user_id")
    if user_id is None:
        g.current_user = None
        g.user_permissions = frozenset()
        return None

    now_ts = int(time.time())
    last_active = session.get("_last_active_at")
    if last_active is not None and (now_ts - int(last_active)) > max_idle_seconds:
        session.clear()
        g.current_user = None
        g.user_permissions = frozenset()
        return None

    user = get_user_by_id(db_path, int(user_id))
    if not user or not user.get("is_active"):
        session.clear()
        g.current_user = None
        g.user_permissions = frozenset()
        return None

    session["_last_active_at"] = now_ts
    g.current_user = user
    g.user_permissions = get_user_permissions(user)
    return user


def configure_session_security(app: Flask, db_path: str | Path) -> None:
    """
    Apply session hardening, template helpers, and per-request user loading to Flask app.
    """
    if not app.config.get("SECRET_KEY"):
        raise RuntimeError("SECRET_KEY must be configured via environment variables.")

    lifetime = int(
        app.config.get("PERMANENT_SESSION_LIFETIME_SECONDS", DEFAULT_SESSION_LIFETIME_SECONDS)
    )
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config.setdefault("SESSION_COOKIE_SECURE", False)
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(seconds=lifetime)

    @app.before_request
    def _security_load_user() -> None:
        load_authenticated_user(db_path, max_idle_seconds=lifetime)

    @app.context_processor
    def _inject_security_helpers() -> Dict[str, Any]:
        return {
            "current_user": g.get("current_user"),
            "user_permissions": g.get("user_permissions", frozenset()),
            "can_access": can_access,
            "has_permission": has_permission,
            "csrf_token": get_csrf_token,
            "Role": Role,
            "Permission": Permission,
        }
