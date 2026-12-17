"""Environment-configured SMTP email alert delivery service for FileGuard Module 5."""

from __future__ import annotations

import logging
import os
import smtplib
import threading
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, List, Optional, Tuple

from alerts.severity import Severity, meets_severity_threshold
from notifications.email_templates import render_alert_email, render_test_email

logger = logging.getLogger(__name__)


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        return max(1, int(raw.strip()))
    except ValueError:
        return default


@dataclass(frozen=True)
class SMTPConfig:
    """SMTP settings loaded strictly from environment variables (never hardcoded)."""

    enabled: bool = False
    host: str = ""
    port: int = 587
    use_tls: bool = True
    use_ssl: bool = False
    username: str = ""
    password: str = ""
    sender: str = "fileguard-alerts@localhost"
    recipients: Tuple[str, ...] = ()
    min_severity: str = Severity.CRITICAL
    timeout_seconds: int = 15

    @classmethod
    def from_env(cls) -> "SMTPConfig":
        raw_to = os.environ.get("SMTP_TO", "")
        recipients = tuple(
            addr.strip() for addr in raw_to.split(",") if addr.strip()
        )
        return cls(
            enabled=_env_bool("SMTP_ENABLED", False),
            host=os.environ.get("SMTP_HOST", "").strip(),
            port=_env_int("SMTP_PORT", 587),
            use_tls=_env_bool("SMTP_USE_TLS", True),
            use_ssl=_env_bool("SMTP_USE_SSL", False),
            username=os.environ.get("SMTP_USERNAME", "").strip(),
            password=os.environ.get("SMTP_PASSWORD", ""),
            sender=os.environ.get("SMTP_FROM", "fileguard-alerts@localhost").strip(),
            recipients=recipients,
            min_severity=os.environ.get("SMTP_MIN_SEVERITY", Severity.CRITICAL).strip()
            or Severity.CRITICAL,
            timeout_seconds=_env_int("SMTP_TIMEOUT_SECONDS", 15),
        )


@dataclass(frozen=True)
class NotificationResult:
    """Outcome of an SMTP alert delivery attempt."""

    sent: bool
    status: str
    error: Optional[str] = None


class EmailNotificationService:
    """Sends multipart SMTP email alerts with safe error handling."""

    def __init__(self, config: Optional[SMTPConfig] = None) -> None:
        self.config = config or SMTPConfig.from_env()

    def _build_message(
        self,
        subject: str,
        plain_body: str,
        html_body: str,
        recipients: List[str],
    ) -> EmailMessage:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = self.config.sender
        msg["To"] = ", ".join(recipients)
        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")
        return msg

    def send_email(
        self,
        subject: str,
        plain_body: str,
        html_body: str,
        recipient_override: Optional[List[str]] = None,
    ) -> NotificationResult:
        """Deliver an email via SMTP, returning NotificationResult without raising."""
        if not self.config.enabled:
            return NotificationResult(
                sent=False,
                status="SMTP notifications are disabled (SMTP_ENABLED=false).",
            )

        recipients = (
            [r.strip() for r in recipient_override if r.strip()]
            if recipient_override is not None
            else list(self.config.recipients)
        )
        if not self.config.host:
            return NotificationResult(
                sent=False,
                status="Skipped: SMTP_HOST is not configured.",
                error="Missing SMTP_HOST",
            )
        if not recipients:
            return NotificationResult(
                sent=False,
                status="Skipped: No recipient addresses configured (SMTP_TO).",
                error="Missing SMTP_TO",
            )

        msg = self._build_message(subject, plain_body, html_body, recipients)

        try:
            if self.config.use_ssl:
                with smtplib.SMTP_SSL(
                    self.config.host,
                    self.config.port,
                    timeout=self.config.timeout_seconds,
                ) as server:
                    if self.config.username and self.config.password:
                        server.login(self.config.username, self.config.password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(
                    self.config.host,
                    self.config.port,
                    timeout=self.config.timeout_seconds,
                ) as server:
                    server.ehlo()
                    if self.config.use_tls:
                        server.starttls()
                        server.ehlo()
                    if self.config.username and self.config.password:
                        server.login(self.config.username, self.config.password)
                    server.send_message(msg)

            return NotificationResult(
                sent=True,
                status=f"Alert email delivered to {', '.join(recipients)}.",
            )
        except Exception as exc:
            logger.warning("SMTP delivery failed: %s", exc)
            return NotificationResult(
                sent=False,
                status=f"SMTP delivery failed: {exc}",
                error=str(exc),
            )

    def send_alert(
        self,
        alert: Any,
        recipient_override: Optional[List[str]] = None,
    ) -> NotificationResult:
        """Send an alert email if severity meets configured min_severity threshold."""
        severity = (
            alert.get("severity", Severity.MEDIUM)
            if isinstance(alert, dict)
            else getattr(alert, "severity", Severity.MEDIUM)
        )
        if not meets_severity_threshold(str(severity), self.config.min_severity):
            return NotificationResult(
                sent=False,
                status=(
                    f"Skipped: severity '{severity}' is below threshold "
                    f"'{self.config.min_severity}'."
                ),
            )

        subject, plain_body, html_body = render_alert_email(alert)
        return self.send_email(
            subject=subject,
            plain_body=plain_body,
            html_body=html_body,
            recipient_override=recipient_override,
        )

    def send_alert_async(
        self,
        alert: Any,
        recipient_override: Optional[List[str]] = None,
    ) -> threading.Thread:
        """Dispatch alert email on a background daemon thread so monitoring stays non-blocking."""

        def _worker() -> None:
            res = self.send_alert(alert, recipient_override=recipient_override)
            if not res.sent and res.error:
                logger.info("Background alert email failed: %s", res.status)

        thread = threading.Thread(
            target=_worker, daemon=True, name="fileguard-smtp-notifier"
        )
        thread.start()
        return thread

    def send_test_notification(
        self, recipient_override: Optional[List[str]] = None
    ) -> NotificationResult:
        """Send a test email verifying SMTP credentials and connectivity."""
        recipients = (
            recipient_override
            if recipient_override is not None
            else list(self.config.recipients)
        )
        display_rcpt = ", ".join(recipients) if recipients else "(none)"
        subject, plain_body, html_body = render_test_email(display_rcpt)
        return self.send_email(
            subject=subject,
            plain_body=plain_body,
            html_body=html_body,
            recipient_override=recipient_override,
        )
