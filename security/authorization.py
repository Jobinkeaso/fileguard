"""Role-based and permission-based access control decorators for FileGuard Module 4."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import abort, g, jsonify, redirect, request, url_for

from security.permissions import (
    Role,
    get_user_permissions,
    has_all_permissions,
    has_permission,
    normalize_role,
)


class PermissionDeniedError(PermissionError):
    """Raised when an authenticated user lacks required role or permission."""


def _expects_json_response() -> bool:
    """Determine whether the caller expects a JSON error instead of an HTML redirect."""
    if request.path.startswith("/api/") or request.path == "/me" or request.is_json:
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    if best == "application/json" and (
        request.accept_mimetypes["application/json"]
        > request.accept_mimetypes["text/html"]
    ):
        return True
    return False


def _unauthorized_response():
    if _expects_json_response():
        return jsonify({"error": "Authentication required."}), 401
    try:
        login_url = url_for("routes.login", next=request.path)
    except Exception:
        login_url = "/login"
    return redirect(login_url)


def _forbidden_response(message: str):
    if _expects_json_response():
        return jsonify({"error": message}), 403
    abort(403, description=message)


def can_access(permission: str) -> bool:
    """Return True if the current request's authenticated user holds `permission`."""
    return has_permission(g.get("current_user"), permission)


def require_permission(permission: str) -> None:
    """Imperative guard raising PermissionDeniedError if current user lacks permission."""
    user = g.get("current_user")
    if user is None:
        raise PermissionDeniedError("Authentication required.")
    if not has_permission(user, permission):
        raise PermissionDeniedError(
            f"Permission '{permission}' is required for this operation."
        )


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Protect a route so only authenticated active users can access it."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if g.get("current_user") is None:
            return _unauthorized_response()
        return fn(*args, **kwargs)

    return wrapper


def role_required(*roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Protect a route so only users with one of the specified roles may access it."""
    allowed = {normalize_role(r) for r in roles}

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = g.get("current_user")
            if user is None:
                return _unauthorized_response()
            if normalize_role(user.get("role")) not in allowed:
                return _forbidden_response(
                    f"Access denied. Required role: {', '.join(sorted(allowed))}."
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def admin_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Protect a route so only administrators may access it."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = g.get("current_user")
        if user is None:
            return _unauthorized_response()
        if normalize_role(user.get("role")) != Role.ADMIN:
            return _forbidden_response("Administrator privileges required.")
        return fn(*args, **kwargs)

    return wrapper


def permission_required(
    permission: str,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Protect a route by checking a granular RBAC permission."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = g.get("current_user")
            if user is None:
                return _unauthorized_response()
            if not has_permission(user, permission):
                return _forbidden_response(
                    f"Forbidden: missing permission '{permission}'."
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def permissions_required(
    *permissions: str,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Protect a route requiring all listed permissions."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = g.get("current_user")
            if user is None:
                return _unauthorized_response()
            if not has_all_permissions(user, permissions):
                missing = sorted(set(permissions) - get_user_permissions(user))
                return _forbidden_response(
                    f"Forbidden: missing permission(s): {', '.join(missing)}."
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator
