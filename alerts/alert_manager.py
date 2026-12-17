"""Security alert generation, classification, acknowledgement, and notification routing."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from database.models import (
    append_audit_log,
    get_setting,
    insert_security_event,
    update_security_event_status,
    upsert_monitored_file,
)
from integrity.integrity_checker import IntegrityStatus, VerificationResult
from monitoring.event_processor import EventType, FileEvent
from security.authorization import PermissionDeniedError
from security.permissions import Permission, has_permission

from alerts.severity import (
    Severity,
    SeverityRules,
    classify_alert_severity,
    meets_severity_threshold,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SecurityAlert:
    """Standardized security alert payload exposed to notifications and dashboard UI."""

    id: int
    event_id: str
    event_type: str
    severity: str
    file_name: str
    file_path: str
    old_path: Optional[str]
    original_hash: Optional[str]
    current_hash: Optional[str]
    file_size: Optional[int]
    integrity_status: Optional[str]
    change_type: Optional[str]
    details: str
    status: str
    created_at: str
    resolved_by: Optional[int] = None
    resolved_at: Optional[str] = None

    @classmethod
    def from_row(cls, row: Dict[str, Any]) -> "SecurityAlert":
        return cls(
            id=int(row["id"]),
            event_id=str(row["event_id"]),
            event_type=str(row["event_type"]),
            severity=str(row["severity"]),
            file_name=str(row["file_name"]),
            file_path=str(row["file_path"]),
            old_path=row.get("old_path"),
            original_hash=row.get("original_hash"),
            current_hash=row.get("current_hash"),
            file_size=row.get("file_size"),
            integrity_status=row.get("integrity_status"),
            change_type=row.get("change_type"),
            details=str(row.get("details", "")),
            status=str(row.get("status", "open")),
            created_at=str(row["created_at"]),
            resolved_by=row.get("resolved_by"),
            resolved_at=row.get("resolved_at"),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "severity": self.severity,
            "file_name": self.file_name,
            "file_path": self.file_path,
            "old_path": self.old_path,
            "original_hash": self.original_hash,
            "current_hash": self.current_hash,
            "file_size": self.file_size,
            "integrity_status": self.integrity_status,
            "change_type": self.change_type,
            "details": self.details,
            "status": self.status,
            "created_at": self.created_at,
            "resolved_by": self.resolved_by,
            "resolved_at": self.resolved_at,
        }


AlertSubscriber = Callable[[SecurityAlert], None]


class AlertManager:
    """
    Central security alert engine connecting Module 1 (monitoring), Module 2 (integrity),
    Module 3 (SQLite Security_Events), Module 4 (RBAC), AuditLogger, and EmailService.
    """

    def __init__(
        self,
        db_path: str | Path,
        severity_rules: Optional[SeverityRules] = None,
        email_service: Optional[Any] = None,
        async_email: bool = True,
    ) -> None:
        self.db_path = Path(db_path).resolve(strict=False)
        self._severity_rules = severity_rules
        self.email_service = email_service
        self.async_email = bool(async_email)
        self._lock = threading.RLock()
        self._subscribers: List[AlertSubscriber] = []

    def get_severity_rules(self) -> SeverityRules:
        """Return explicit rules or load suspicious_extensions dynamically from DB settings."""
        if self._severity_rules is not None:
            return self._severity_rules
        raw_exts = get_setting(self.db_path, "suspicious_extensions", "")
        return SeverityRules.from_csv_extensions(raw_exts)

    def subscribe(self, callback: AlertSubscriber) -> None:
        if not callable(callback):
            raise TypeError("Alert subscriber must be callable.")
        with self._lock:
            if callback not in self._subscribers:
                self._subscribers.append(callback)

    def unsubscribe(self, callback: AlertSubscriber) -> None:
        with self._lock:
            self._subscribers = [cb for cb in self._subscribers if cb != callback]

    def _dispatch_notifications(self, alert: SecurityAlert) -> None:
        with self._lock:
            callbacks = list(self._subscribers)
        for cb in callbacks:
            try:
                cb(alert)
            except Exception as exc:
                logger.exception("Alert subscriber %r failed: %s", cb, exc)

        if self.email_service is not None:
            try:
                min_sev = getattr(
                    getattr(self.email_service, "config", None),
                    "min_severity",
                    Severity.CRITICAL,
                )
                if meets_severity_threshold(alert.severity, min_sev):
                    if self.async_email:
                        self.email_service.send_alert_async(alert.to_dict())
                    else:
                        self.email_service.send_alert(alert.to_dict())
            except Exception as exc:
                logger.exception(
                    "Failed dispatching alert email for #%s: %s", alert.id, exc
                )

    def create_alert(
        self,
        event_type: str,
        file_path: str,
        details: str,
        severity: Optional[str] = None,
        file_name: Optional[str] = None,
        event_id: Optional[str] = None,
        old_path: Optional[str] = None,
        original_hash: Optional[str] = None,
        current_hash: Optional[str] = None,
        file_size: Optional[int] = None,
        integrity_status: Optional[str] = None,
        change_type: Optional[str] = None,
        has_baseline: bool = False,
        created_at: Optional[str] = None,
        notify: bool = True,
    ) -> SecurityAlert:
        """Classify, persist, and dispatch a new security alert."""
        resolved_severity = severity or classify_alert_severity(
            event_type=event_type,
            file_path=file_path,
            has_baseline=has_baseline,
            integrity_status=integrity_status,
            change_type=change_type,
            rules=self.get_severity_rules(),
        )

        row = insert_security_event(
            db_path=self.db_path,
            event_id=event_id,
            event_type=event_type,
            severity=resolved_severity,
            file_name=file_name,
            file_path=file_path,
            old_path=old_path,
            original_hash=original_hash,
            current_hash=current_hash,
            file_size=file_size,
            integrity_status=integrity_status,
            change_type=change_type,
            details=details,
            created_at=created_at,
        )
        alert = SecurityAlert.from_row(row)
        if notify:
            self._dispatch_notifications(alert)
        return alert

    def handle_monitoring_event(self, event: FileEvent) -> Optional[SecurityAlert]:
        """Convert a Module 1 FileEvent (e.g. service_interrupted, access_error) into an alert."""
        if event.event_type == EventType.SERVICE_STARTED:
            # Record low-severity service startup without emailing
            return self.create_alert(
                event_type=event.event_type,
                file_path=event.file_path,
                file_name=event.file_name,
                event_id=event.event_id,
                change_type=event.event_type,
                details=event.details or "Monitoring service started.",
                created_at=event.timestamp,
                notify=False,
            )

        description = (
            event.details
            or f"File system monitoring detected '{event.event_type}' for '{event.file_name}'."
        )
        return self.create_alert(
            event_type=event.event_type,
            file_path=event.file_path,
            file_name=event.file_name,
            event_id=event.event_id,
            old_path=event.old_path,
            file_size=event.file_size,
            change_type=event.event_type,
            details=description,
            created_at=event.timestamp,
            notify=True,
        )

    def handle_verification_result(
        self, result: VerificationResult
    ) -> Optional[SecurityAlert]:
        """
        Persist Module 2 VerificationResult into Monitored_Files and generate a
        classified SecurityAlert whenever integrity is not 'verified'.
        """
        canonical = str(Path(result.file_path).resolve(strict=False))
        file_size = 0
        if Path(canonical).exists() and Path(canonical).is_file():
            try:
                file_size = Path(canonical).stat().st_size
            except OSError:
                file_size = 0

        upsert_monitored_file(
            db_path=self.db_path,
            file_path=canonical,
            file_size=file_size,
            integrity_status=result.integrity_status,
            current_hash=result.current_hash,
            last_verified_at=result.verification_time,
        )

        if result.integrity_status == IntegrityStatus.VERIFIED:
            return None

        event_type_map = {
            IntegrityStatus.VIOLATION: "integrity_violation",
            IntegrityStatus.MISSING: "deleted",
            IntegrityStatus.UNBASELINED: "created",
            IntegrityStatus.ACCESS_ERROR: "access_error",
        }
        mapped_type = event_type_map.get(
            result.integrity_status, "integrity_violation"
        )
        if result.change_type in ("renamed", "moved"):
            mapped_type = result.change_type

        details = result.details or (
            f"Integrity verification flagged '{Path(canonical).name}' as "
            f"'{result.integrity_status}' ({result.change_type})."
        )

        return self.create_alert(
            event_type=mapped_type,
            file_path=canonical,
            file_name=Path(canonical).name,
            original_hash=result.original_hash,
            current_hash=result.current_hash,
            file_size=file_size if result.integrity_status != IntegrityStatus.MISSING else None,
            integrity_status=result.integrity_status,
            change_type=result.change_type,
            has_baseline=bool(result.original_hash),
            details=details,
            created_at=result.verification_time,
            notify=True,
        )

    def record_unauthorized_baseline_attempt(
        self,
        actor_username: str,
        file_path: str,
        details: str = "",
        actor_id: Optional[int] = None,
        ip_address: str = "",
    ) -> SecurityAlert:
        """Raise a Critical alert and audit entry on unauthorized baseline modification attempts."""
        msg = (
            details
            or f"Unauthorized baseline update attempt by '{actor_username}' on '{file_path}'."
        )
        alert = self.create_alert(
            event_type="unauthorized_baseline_attempt",
            severity=Severity.CRITICAL,
            file_path=file_path,
            details=msg,
            has_baseline=True,
            notify=True,
        )
        append_audit_log(
            db_path=self.db_path,
            actor_id=actor_id,
            actor_username=actor_username or "unknown",
            action="unauthorized_baseline_attempt",
            target_type="file_baseline",
            target_id=file_path,
            details=msg,
            ip_address=ip_address,
        )
        return alert

    def acknowledge_alert(
        self,
        alert_id: int,
        actor: Dict[str, Any],
        ip_address: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Acknowledge an alert (requires Permission.MANAGE_ALERTS) and audit log it."""
        return self._transition_alert(
            alert_id=alert_id,
            new_status="acknowledged",
            actor=actor,
            audit_action="alert_acknowledged",
            ip_address=ip_address,
        )

    def resolve_alert(
        self,
        alert_id: int,
        actor: Dict[str, Any],
        ip_address: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Resolve an alert (requires Permission.MANAGE_ALERTS) and audit log it."""
        return self._transition_alert(
            alert_id=alert_id,
            new_status="resolved",
            actor=actor,
            audit_action="alert_resolved",
            ip_address=ip_address,
        )

    def _transition_alert(
        self,
        alert_id: int,
        new_status: str,
        actor: Dict[str, Any],
        audit_action: str,
        ip_address: str = "",
    ) -> Optional[Dict[str, Any]]:
        if not actor or not has_permission(actor, Permission.MANAGE_ALERTS):
            raise PermissionDeniedError(
                "Administrator permission 'manage_alerts' is required to update alert status."
            )

        updated = update_security_event_status(
            self.db_path,
            event_id=alert_id,
            new_status=new_status,
            resolved_by=actor.get("id"),
        )
        if updated is None:
            return None

        append_audit_log(
            db_path=self.db_path,
            actor_id=actor.get("id"),
            actor_username=actor.get("username", "admin"),
            action=audit_action,
            target_type="security_event",
            target_id=alert_id,
            details=f"Alert #{alert_id} transitioned to '{new_status}'.",
            ip_address=ip_address,
        )
        return updated
