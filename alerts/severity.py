"""Configurable severity levels and classification rules for FileGuard alerts."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, FrozenSet, Optional, Tuple


class Severity:
    """Standardized FileGuard alert severity levels."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    ALL: Tuple[str, ...] = (CRITICAL, HIGH, MEDIUM, LOW)


SEVERITY_RANK: Dict[str, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

DEFAULT_SUSPICIOUS_EXTENSIONS: FrozenSet[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".py",
        ".sh",
        ".msi",
        ".scr",
    }
)


def normalize_severity(severity: Optional[str], default: str = Severity.MEDIUM) -> str:
    """Normalize a severity label case-insensitively to canonical casing."""
    if not severity:
        return default
    lookup = {s.lower(): s for s in Severity.ALL}
    return lookup.get(str(severity).strip().lower(), default)


def meets_severity_threshold(severity: str, min_severity: str) -> bool:
    """Return True when `severity` is at or above `min_severity`."""
    return SEVERITY_RANK.get(normalize_severity(severity), 0) >= SEVERITY_RANK.get(
        normalize_severity(min_severity, Severity.CRITICAL), 4
    )


@dataclass
class SeverityRules:
    """Configurable classification rules for FileGuard security alerts."""

    suspicious_extensions: FrozenSet[str] = field(
        default_factory=lambda: DEFAULT_SUSPICIOUS_EXTENSIONS
    )
    critical_path_keywords: Tuple[str, ...] = (
        ".env",
        "secret",
        "passwd",
        "shadow",
        "credentials",
        "auth",
        "security",
    )
    event_overrides: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_csv_extensions(
        cls,
        raw_extensions: str,
        critical_path_keywords: Optional[Tuple[str, ...]] = None,
        event_overrides: Optional[Dict[str, str]] = None,
    ) -> "SeverityRules":
        exts = frozenset(
            e.strip().lower()
            for e in (raw_extensions or "").split(",")
            if e.strip()
        ) or DEFAULT_SUSPICIOUS_EXTENSIONS
        return cls(
            suspicious_extensions=exts,
            critical_path_keywords=critical_path_keywords
            or (".env", "secret", "passwd", "shadow", "credentials", "auth", "security"),
            event_overrides=dict(event_overrides or {}),
        )


def classify_alert_severity(
    event_type: str,
    file_path: str = "",
    has_baseline: bool = False,
    integrity_status: Optional[str] = None,
    change_type: Optional[str] = None,
    rules: Optional[SeverityRules] = None,
) -> str:
    """
    Determine alert severity (Critical, High, Medium, Low) from event context and rules.
    """
    active_rules = rules or SeverityRules()
    normalized_type = str(event_type or "").strip().lower()

    if normalized_type in active_rules.event_overrides:
        return normalize_severity(active_rules.event_overrides[normalized_type])

    path_lower = str(file_path or "").lower()
    ext = Path(file_path).suffix.lower() if file_path else ""
    is_critical_asset = any(kw in path_lower for kw in active_rules.critical_path_keywords)

    # 1. Explicit critical security events
    if normalized_type in (
        "integrity_violation",
        "unauthorized_baseline_attempt",
        "service_interrupted",
    ):
        return Severity.CRITICAL

    # 2. SHA-256 mismatch or missing baselined file
    if integrity_status == "violation":
        return Severity.CRITICAL
    if integrity_status == "missing" or normalized_type == "deleted":
        return Severity.CRITICAL if has_baseline or is_critical_asset else Severity.HIGH

    # 3. Unauthorized file modification
    if normalized_type == "modified" or change_type == "modified":
        return Severity.CRITICAL if (has_baseline or is_critical_asset) else Severity.HIGH

    # 4. File renamed or moved
    if normalized_type in ("renamed", "moved") or change_type in ("renamed", "moved"):
        return Severity.CRITICAL if (has_baseline and is_critical_asset) else Severity.HIGH

    # 5. Suspicious file creation / unbaselined discovery
    if normalized_type == "created" or integrity_status == "unbaselined":
        if ext in active_rules.suspicious_extensions:
            return Severity.CRITICAL if is_critical_asset else Severity.HIGH
        return Severity.HIGH if is_critical_asset else Severity.MEDIUM

    # 6. Access errors & service lifecycle
    if normalized_type == "access_error" or integrity_status == "access_error":
        return Severity.HIGH
    if normalized_type == "service_stopped":
        return Severity.MEDIUM
    if normalized_type == "service_started":
        return Severity.LOW

    return Severity.MEDIUM
