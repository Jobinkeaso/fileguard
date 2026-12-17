"""Role definitions and fine-grained RBAC permissions for FileGuard Module 4."""

from __future__ import annotations

from typing import Any, Dict, FrozenSet, Iterable, Optional, Union


class Role:
    """Supported FileGuard RBAC roles."""

    ADMIN = "admin"
    VIEWER = "viewer"
    ALL: FrozenSet[str] = frozenset({ADMIN, VIEWER})


class Permission:
    """Granular permissions enforced across FileGuard backend APIs and UI views."""

    # Shared read / monitoring visibility permissions (Admin + Viewer)
    VIEW_DASHBOARD = "view_dashboard"
    VIEW_MONITORED_FILES = "view_monitored_files"
    VIEW_DIRECTORIES = "view_directories"
    VIEW_INTEGRITY_STATUS = "view_integrity_status"
    VIEW_SECURITY_ALERTS = "view_security_alerts"
    VIEW_ACTIVITY_LOGS = "view_activity_logs"
    DOWNLOAD_REPORTS = "download_reports"

    # Administrative mutation & management permissions (Admin only)
    ADD_DIRECTORY = "add_directory"
    REMOVE_DIRECTORY = "remove_directory"
    MANAGE_USERS = "manage_users"
    APPROVE_BASELINES = "approve_baselines"
    CHANGE_SETTINGS = "change_settings"
    GENERATE_REPORTS = "generate_reports"
    MANAGE_ALERTS = "manage_alerts"
    CONTROL_MONITORING = "control_monitoring"
    RUN_VERIFICATION = "run_verification"


VIEWER_PERMISSIONS: FrozenSet[str] = frozenset(
    {
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_MONITORED_FILES,
        Permission.VIEW_DIRECTORIES,
        Permission.VIEW_INTEGRITY_STATUS,
        Permission.VIEW_SECURITY_ALERTS,
        Permission.VIEW_ACTIVITY_LOGS,
        Permission.DOWNLOAD_REPORTS,
    }
)

ADMIN_ONLY_PERMISSIONS: FrozenSet[str] = frozenset(
    {
        Permission.ADD_DIRECTORY,
        Permission.REMOVE_DIRECTORY,
        Permission.MANAGE_USERS,
        Permission.APPROVE_BASELINES,
        Permission.CHANGE_SETTINGS,
        Permission.GENERATE_REPORTS,
        Permission.MANAGE_ALERTS,
        Permission.CONTROL_MONITORING,
        Permission.RUN_VERIFICATION,
    }
)

ADMIN_PERMISSIONS: FrozenSet[str] = VIEWER_PERMISSIONS | ADMIN_ONLY_PERMISSIONS

ROLE_PERMISSIONS: Dict[str, FrozenSet[str]] = {
    Role.VIEWER: VIEWER_PERMISSIONS,
    Role.ADMIN: ADMIN_PERMISSIONS,
}


def normalize_role(role: Optional[str]) -> str:
    """Normalize a role name to lowercase stripped form."""
    return str(role or "").strip().lower()


def get_role_permissions(role: Optional[str]) -> FrozenSet[str]:
    """Return the immutable permission set granted to a role."""
    return ROLE_PERMISSIONS.get(normalize_role(role), frozenset())


def get_user_permissions(user: Optional[Dict[str, Any]]) -> FrozenSet[str]:
    """Return the permission set for an active user dict (empty if inactive/None)."""
    if not user or not user.get("is_active", 1):
        return frozenset()
    return get_role_permissions(user.get("role"))


def has_permission(
    user_or_role: Union[Optional[Dict[str, Any]], Optional[str]],
    permission: str,
) -> bool:
    """Check whether a user dict or role string holds a specific permission."""
    if isinstance(user_or_role, dict):
        return permission in get_user_permissions(user_or_role)
    return permission in get_role_permissions(user_or_role)


def has_all_permissions(
    user_or_role: Union[Optional[Dict[str, Any]], Optional[str]],
    permissions: Iterable[str],
) -> bool:
    """Return True only if all specified permissions are granted."""
    return all(has_permission(user_or_role, perm) for perm in permissions)
