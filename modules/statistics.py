"""Real-time dashboard statistics and Chart.js analytics backed by SQLite."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

from database.db import query_all, query_one
from database.models import (
    get_dashboard_statistics,
    get_integrity_status_summary,
    list_security_events,
    verify_audit_chain,
)


def compute_statistics_from_db(db_path: str | Path) -> Dict[str, Any]:
    """Compute KPI metrics and all 5 Chart.js datasets directly from SQLite."""
    base_stats = get_dashboard_statistics(db_path)
    integrity = get_integrity_status_summary(db_path)
    file_counts = integrity["status_counts"]
    sev_counts = base_stats["events_by_severity"]

    # File activity counts by event_type
    type_rows = query_all(
        db_path,
        "SELECT event_type, COUNT(*) AS cnt FROM Security_Events GROUP BY event_type",
    )
    event_type_counts = {row["event_type"]: int(row["cnt"]) for row in type_rows}

    created_count = max(
        file_counts.get("unbaselined", 0),
        event_type_counts.get("created", 0),
    )
    modified_count = max(
        file_counts.get("violation", 0),
        event_type_counts.get("modified", 0) + event_type_counts.get("integrity_violation", 0),
    )
    deleted_count = max(
        file_counts.get("missing", 0),
        event_type_counts.get("deleted", 0),
    )

    file_activity_chart = {
        "labels": ["Created", "Modified / Mismatch", "Deleted", "Renamed", "Moved", "Access Error"],
        "values": [
            event_type_counts.get("created", 0),
            event_type_counts.get("modified", 0) + event_type_counts.get("integrity_violation", 0),
            event_type_counts.get("deleted", 0),
            event_type_counts.get("renamed", 0),
            event_type_counts.get("moved", 0),
            event_type_counts.get("access_error", 0),
        ],
    }

    alert_severity_distribution = {
        "labels": ["Critical", "High", "Medium", "Low"],
        "values": [
            sev_counts.get("Critical", 0),
            sev_counts.get("High", 0),
            sev_counts.get("Medium", 0),
            sev_counts.get("Low", 0),
        ],
    }

    # Daily file modification & activity trends over last 14 days
    today = datetime.now(timezone.utc).date()
    days = [(today - timedelta(days=offset)).isoformat() for offset in range(13, -1, -1)]
    trend_rows = query_all(
        db_path,
        """
        SELECT substr(created_at, 1, 10) AS day, event_type, COUNT(*) AS cnt
        FROM Security_Events
        WHERE substr(created_at, 1, 10) >= ?
        GROUP BY day, event_type
        ORDER BY day ASC
        """,
        (days[0],),
    )
    day_bucket: Dict[str, Dict[str, int]] = {
        d: {"modifications": 0, "creations": 0, "deletions": 0, "total": 0}
        for d in days
    }
    for row in trend_rows:
        d = row["day"]
        if d not in day_bucket:
            continue
        cnt = int(row["cnt"])
        et = row["event_type"]
        day_bucket[d]["total"] += cnt
        if et in ("modified", "integrity_violation", "renamed", "moved"):
            day_bucket[d]["modifications"] += cnt
        elif et == "created":
            day_bucket[d]["creations"] += cnt
        elif et == "deleted":
            day_bucket[d]["deletions"] += cnt

    daily_modification_trends = {
        "labels": days,
        "modifications": [day_bucket[d]["modifications"] for d in days],
        "creations": [day_bucket[d]["creations"] for d in days],
        "deletions": [day_bucket[d]["deletions"] for d in days],
        "total": [day_bucket[d]["total"] for d in days],
    }

    integrity_verification_stats = {
        "labels": ["Verified", "Violation", "Missing", "Unbaselined", "Access Error"],
        "values": [
            file_counts.get("verified", 0),
            file_counts.get("violation", 0),
            file_counts.get("missing", 0),
            file_counts.get("unbaselined", 0),
            file_counts.get("access_error", 0),
        ],
    }

    # Monitored directory activity
    dir_rows = query_all(
        db_path,
        """
        SELECT
            md.id,
            md.label,
            md.path,
            md.is_active,
            (SELECT COUNT(*) FROM Monitored_Files mf WHERE mf.directory_id = md.id) AS file_count,
            (SELECT COUNT(*) FROM Monitored_Files mf WHERE mf.directory_id = md.id AND mf.integrity_status = 'violation') AS violation_count,
            (SELECT COUNT(*) FROM Security_Events se WHERE se.file_path LIKE md.path || '%') AS event_count
        FROM Monitored_Directories md
        ORDER BY event_count DESC, file_count DESC, md.id ASC
        LIMIT 10
        """,
    )
    monitored_directory_activity = {
        "labels": [r["label"] or Path(r["path"]).name for r in dir_rows],
        "file_counts": [int(r["file_count"] or 0) for r in dir_rows],
        "event_counts": [int(r["event_count"] or 0) for r in dir_rows],
        "violation_counts": [int(r["violation_count"] or 0) for r in dir_rows],
        "directories": dir_rows,
    }

    audit_chain = verify_audit_chain(db_path)
    recent_events = list_security_events(db_path, limit=12)

    return {
        "kpis": {
            "total_monitored_files": base_stats["monitored_files"],
            "total_monitored_folders": base_stats["monitored_directories"],
            "active_monitored_folders": base_stats["active_directories"],
            "modified_files": file_counts.get("violation", 0),
            "newly_created_files": file_counts.get("unbaselined", 0),
            "deleted_files": file_counts.get("missing", 0),
            "verified_files": file_counts.get("verified", 0),
            "modified_events": modified_count,
            "created_events": created_count,
            "deleted_events": deleted_count,
            "integrity_verification_status": base_stats["integrity_status"],
            "total_security_alerts": base_stats["security_events_total"],
            "open_alerts": base_stats["events_by_status"].get("open", 0),
            "critical_alerts": sev_counts.get("Critical", 0),
            "high_alerts": sev_counts.get("High", 0),
            "medium_alerts": sev_counts.get("Medium", 0),
            "low_alerts": sev_counts.get("Low", 0),
            "active_baselines": base_stats["active_baselines"],
            "audit_logs_total": base_stats["audit_logs_total"],
        },
        "charts": {
            "file_activity": file_activity_chart,
            "alert_severity": alert_severity_distribution,
            "daily_trends": daily_modification_trends,
            "integrity_status": integrity_verification_stats,
            "directory_activity": monitored_directory_activity,
        },
        "audit_chain": audit_chain,
        "recent_events": recent_events,
    }


def collect_dashboard_statistics(runtime: Any) -> Dict[str, Any]:
    """Combine SQLite statistics with live Module 1 & 2 service telemetry."""
    data = compute_statistics_from_db(runtime.db_path)
    watcher = asdict(runtime.file_watcher.get_status())
    scheduler = asdict(runtime.verification_scheduler.get_status())
    data["kpis"]["monitoring_service_status"] = "running" if watcher["running"] else "stopped"
    data["watcher"] = watcher
    data["scheduler"] = scheduler
    return data
