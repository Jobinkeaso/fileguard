"""Alert history retrieval, search, filtering, and summary reporting."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from database.db import query_all, query_one
from database.models import VALID_EVENT_STATUSES, list_security_events
from security.authorization import PermissionDeniedError
from security.permissions import Permission, has_permission

from alerts.severity import Severity


class AlertHistoryService:
    """Provides filtered alert queries and aggregations for Module 6's dashboard."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).resolve(strict=False)

    @staticmethod
    def _check_view_permission(actor: Optional[Dict[str, Any]]) -> None:
        if actor is not None and not has_permission(actor, Permission.VIEW_SECURITY_ALERTS):
            raise PermissionDeniedError("Permission 'view_security_alerts' is required.")

    def list_alerts(
        self,
        severity: str = "",
        status: str = "",
        alert_type: str = "",
        search: str = "",
        limit: int = 100,
        offset: int = 0,
        actor: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve security alerts filtered by severity, status, type, or search text."""
        self._check_view_permission(actor)
        return list_security_events(
            self.db_path,
            severity=severity,
            status=status,
            event_type=alert_type,
            search=search,
            limit=limit,
            offset=offset,
        )

    def get_alert(
        self, alert_id: int, actor: Optional[Dict[str, Any]] = None
    ) -> Optional[Dict[str, Any]]:
        """Fetch a single security alert by primary key ID."""
        self._check_view_permission(actor)
        return query_one(
            self.db_path,
            """
            SELECT se.*, u.username AS resolved_by_username
            FROM Security_Events se
            LEFT JOIN Users u ON se.resolved_by = u.id
            WHERE se.id = ?
            """,
            (alert_id,),
        )

    def get_recent_critical_alerts(
        self, limit: int = 10, actor: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Return most recent Critical alerts."""
        return self.list_alerts(severity=Severity.CRITICAL, limit=limit, actor=actor)

    def get_alert_summary(
        self, actor: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Aggregate open/acknowledged/resolved and severity counts for dashboard cards."""
        self._check_view_permission(actor)
        sev_rows = query_all(
            self.db_path,
            "SELECT severity, COUNT(*) AS cnt FROM Security_Events GROUP BY severity",
        )
        status_rows = query_all(
            self.db_path,
            "SELECT status, COUNT(*) AS cnt FROM Security_Events GROUP BY status",
        )
        type_rows = query_all(
            self.db_path,
            "SELECT event_type, COUNT(*) AS cnt FROM Security_Events GROUP BY event_type",
        )

        by_severity = {s: 0 for s in Severity.ALL}
        for row in sev_rows:
            by_severity[row["severity"]] = int(row["cnt"])

        by_status = {s: 0 for s in VALID_EVENT_STATUSES}
        for row in status_rows:
            by_status[row["status"]] = int(row["cnt"])

        by_type = {r["event_type"]: int(r["cnt"]) for r in type_rows}

        return {
            "total_alerts": sum(by_severity.values()),
            "open_alerts": by_status.get("open", 0),
            "by_severity": by_severity,
            "by_status": by_status,
            "by_type": by_type,
        }
