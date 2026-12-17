"""FileGuard Module 5: Security Alert Management & Severity Classification."""

from __future__ import annotations

from alerts.alert_history import AlertHistoryService
from alerts.alert_manager import AlertManager, AlertSubscriber, SecurityAlert
from alerts.severity import (
    DEFAULT_SUSPICIOUS_EXTENSIONS,
    SEVERITY_RANK,
    Severity,
    SeverityRules,
    classify_alert_severity,
    meets_severity_threshold,
    normalize_severity,
)

__all__ = [
    "AlertHistoryService",
    "AlertManager",
    "AlertSubscriber",
    "DEFAULT_SUSPICIOUS_EXTENSIONS",
    "SEVERITY_RANK",
    "SecurityAlert",
    "Severity",
    "SeverityRules",
    "classify_alert_severity",
    "meets_severity_threshold",
    "normalize_severity",
]
