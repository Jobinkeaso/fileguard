"""Tamper-evident hash-chained audit logging service for FileGuard Module 5."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from database.models import append_audit_log, list_audit_logs
from security.authorization import PermissionDeniedError
from security.permissions import Permission, has_permission


@dataclass(frozen=True)
class AuditRecord:
    """Structured hash-chained audit record exposing all contract fields."""

    log_id: int
    timestamp: str
    user_id: Optional[int]
    username: str
    activity: str
    details: str
    previous_hash: str
    current_hash: str
    target_type: str = ""
    target_id: str = ""
    ip_address: str = ""

    @classmethod
    def from_row(cls, row: Dict[str, Any]) -> "AuditRecord":
        return cls(
            log_id=int(row["id"]),
            timestamp=str(row["created_at"]),
            user_id=row.get("actor_id"),
            username=str(row["actor_username"]),
            activity=str(row["action"]),
            details=str(row.get("details", "")),
            previous_hash=str(row["prev_hash"]),
            current_hash=str(row["record_hash"]),
            target_type=str(row.get("target_type", "")),
            target_id=str(row.get("target_id", "")),
            ip_address=str(row.get("ip_address", "")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "log_id": self.log_id,
            "timestamp": self.timestamp,
            "user_id": self.user_id,
            "username": self.username,
            "activity": self.activity,
            "details": self.details,
            "previous_hash": self.previous_hash,
            "current_hash": self.current_hash,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "ip_address": self.ip_address,
        }


class AuditLogger:
    """
    Records security-relevant administrative and user actions as hash-chained entries
    in Member 3's Audit_Logs table.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).resolve(strict=False)

    def log_activity(
        self,
        actor_username: str,
        activity: str,
        details: str = "",
        user_id: Optional[int] = None,
        target_type: str = "",
        target_id: str | int = "",
        ip_address: str = "",
    ) -> AuditRecord:
        row = append_audit_log(
            db_path=self.db_path,
            actor_id=user_id,
            actor_username=actor_username,
            action=activity,
            target_type=target_type,
            target_id=target_id,
            details=details,
            ip_address=ip_address,
        )
        return AuditRecord.from_row(row)

    def log_login(
        self,
        username: str,
        user_id: Optional[int] = None,
        success: bool = True,
        ip_address: str = "",
        details: str = "",
    ) -> AuditRecord:
        action = "user_login" if success else "login_failed"
        msg = details or (
            f"User '{username}' logged in successfully."
            if success
            else f"Failed login attempt for '{username}'."
        )
        return self.log_activity(
            actor_username=username,
            activity=action,
            details=msg,
            user_id=user_id,
            target_type="user",
            target_id=user_id if user_id is not None else username,
            ip_address=ip_address,
        )

    def log_logout(
        self,
        username: str,
        user_id: Optional[int] = None,
        ip_address: str = "",
    ) -> AuditRecord:
        return self.log_activity(
            actor_username=username,
            activity="user_logout",
            details=f"User '{username}' logged out.",
            user_id=user_id,
            target_type="user",
            target_id=user_id if user_id is not None else username,
            ip_address=ip_address,
        )

    def log_monitoring_config_change(
        self,
        actor: Dict[str, Any],
        activity: str,
        details: str,
        target_id: str = "monitoring",
        ip_address: str = "",
    ) -> AuditRecord:
        return self.log_activity(
            actor_username=actor.get("username", "system"),
            activity=activity,
            details=details,
            user_id=actor.get("id"),
            target_type="monitoring_config",
            target_id=target_id,
            ip_address=ip_address,
        )

    def log_directory_change(
        self,
        actor: Dict[str, Any],
        added: bool,
        directory_id: int | str,
        path: str,
        ip_address: str = "",
    ) -> AuditRecord:
        action = "directory_added" if added else "directory_removed"
        verb = "Added" if added else "Removed"
        return self.log_activity(
            actor_username=actor.get("username", "admin"),
            activity=action,
            details=f"{verb} monitored directory '{path}'.",
            user_id=actor.get("id"),
            target_type="monitored_directory",
            target_id=directory_id,
            ip_address=ip_address,
        )

    def log_baseline_change(
        self,
        actor: Dict[str, Any],
        activity: str,
        baseline_id: str,
        file_path: str,
        notes: str = "",
        ip_address: str = "",
    ) -> AuditRecord:
        msg = f"Baseline event '{activity}' for '{file_path}'."
        if notes:
            msg += f" Notes: {notes}"
        return self.log_activity(
            actor_username=actor.get("username", "admin"),
            activity=activity,
            details=msg,
            user_id=actor.get("id"),
            target_type="file_baseline",
            target_id=baseline_id,
            ip_address=ip_address,
        )

    def log_user_management(
        self,
        actor: Dict[str, Any],
        activity: str,
        target_user_id: int | str,
        details: str,
        ip_address: str = "",
    ) -> AuditRecord:
        return self.log_activity(
            actor_username=actor.get("username", "admin"),
            activity=activity,
            details=details,
            user_id=actor.get("id"),
            target_type="user",
            target_id=target_user_id,
            ip_address=ip_address,
        )

    def log_alert_acknowledgement(
        self,
        actor: Dict[str, Any],
        alert_id: int,
        status: str = "acknowledged",
        ip_address: str = "",
    ) -> AuditRecord:
        return self.log_activity(
            actor_username=actor.get("username", "admin"),
            activity="alert_acknowledged" if status == "acknowledged" else "alert_resolved",
            details=f"Alert #{alert_id} marked '{status}'.",
            user_id=actor.get("id"),
            target_type="security_event",
            target_id=alert_id,
            ip_address=ip_address,
        )

    def log_setting_change(
        self,
        actor: Dict[str, Any],
        keys: List[str],
        details: str = "",
        ip_address: str = "",
    ) -> AuditRecord:
        joined = ", ".join(sorted(keys))
        return self.log_activity(
            actor_username=actor.get("username", "admin"),
            activity="settings_updated",
            details=details or f"Updated application settings: {joined}.",
            user_id=actor.get("id"),
            target_type="application_settings",
            target_id=joined,
            ip_address=ip_address,
        )

    def list_records(
        self,
        search: str = "",
        action: str = "",
        actor_username: str = "",
        limit: int = 100,
        offset: int = 0,
        viewer_actor: Optional[Dict[str, Any]] = None,
    ) -> List[AuditRecord]:
        if viewer_actor is not None and not has_permission(
            viewer_actor, Permission.VIEW_ACTIVITY_LOGS
        ):
            raise PermissionDeniedError("Permission 'view_activity_logs' is required.")
        rows = list_audit_logs(
            self.db_path,
            search=search,
            action=action,
            actor=actor_username,
            limit=limit,
            offset=offset,
        )
        return [AuditRecord.from_row(r) for r in rows]
