"""FileGuard Module 6: Dashboard Statistics & ReportLab PDF Generation."""

from __future__ import annotations

from modules.report_generator import GeneratedReport, SecurityReportGenerator
from modules.statistics import collect_dashboard_statistics, compute_statistics_from_db

__all__ = [
    "GeneratedReport",
    "SecurityReportGenerator",
    "collect_dashboard_statistics",
    "compute_statistics_from_db",
]
