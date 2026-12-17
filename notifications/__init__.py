"""FileGuard Module 5: SMTP Email Alert Notifications."""

from __future__ import annotations

from notifications.email_service import (
    EmailNotificationService,
    NotificationResult,
    SMTPConfig,
)
from notifications.email_templates import render_alert_email, render_test_email

__all__ = [
    "EmailNotificationService",
    "NotificationResult",
    "SMTPConfig",
    "render_alert_email",
    "render_test_email",
]
