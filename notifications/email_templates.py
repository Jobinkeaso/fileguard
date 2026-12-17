"""Plaintext and HTML email templates for FileGuard security alert notifications."""

from __future__ import annotations

import html
from typing import Any, Dict, Tuple


def _field(alert: Any, key: str, default: Any = None) -> Any:
    if isinstance(alert, dict):
        return alert.get(key, default)
    return getattr(alert, key, default)


def render_alert_email(alert: Any) -> Tuple[str, str, str]:
    """
    Build (subject, plain_text_body, html_body) for a security alert notification.
    """
    alert_id = _field(alert, "id", "N/A")
    severity = str(_field(alert, "severity", "Critical"))
    event_type = str(_field(alert, "event_type", "security_alert"))
    file_name = str(_field(alert, "file_name", "Unknown"))
    file_path = str(_field(alert, "file_path", "Unknown"))
    old_path = _field(alert, "old_path")
    original_hash = _field(alert, "original_hash") or "N/A"
    current_hash = _field(alert, "current_hash") or "N/A"
    timestamp = str(_field(alert, "created_at", ""))
    details = str(_field(alert, "details", ""))

    readable_type = event_type.replace("_", " ").title()
    subject = f"[FileGuard {severity.upper()}] {readable_type} - {file_name}"

    text_lines = [
        "FileGuard – File Integrity Monitoring Security Alert",
        "====================================================",
        f"Alert ID:       #{alert_id}",
        f"Severity:       {severity}",
        f"Event Type:     {readable_type} ({event_type})",
        f"Timestamp:      {timestamp}",
        f"Target File:    {file_path}",
    ]
    if old_path:
        text_lines.append(f"Previous Path:  {old_path}")
    text_lines.extend(
        [
            f"Original Hash:  {original_hash}",
            f"Current Hash:   {current_hash}",
            "",
            "Details:",
            details,
            "",
            "Action Required: Sign into FileGuard to review, verify baselines, and acknowledge this alert.",
        ]
    )
    plain_body = "\n".join(text_lines)

    badge_colors = {
        "Critical": "#dc2626",
        "High": "#ea580c",
        "Medium": "#d97706",
        "Low": "#0284c7",
    }
    badge_color = badge_colors.get(severity, "#dc2626")

    old_path_row = (
        f"<tr><td style='padding:6px 10px;color:#94a3b8;'>Previous Path</td>"
        f"<td style='padding:6px 10px;font-family:monospace;'>{html.escape(str(old_path))}</td></tr>"
        if old_path
        else ""
    )

    html_body = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:Segoe UI,Arial,sans-serif;">
  <div style="max-width:640px;margin:0 auto;background:#0f172a;border:1px solid #1e293b;border-radius:10px;overflow:hidden;">
    <div style="padding:18px 22px;background:#111827;border-bottom:1px solid #1e293b;">
      <span style="display:inline-block;padding:4px 10px;border-radius:999px;background:{badge_color};color:#fff;font-size:12px;font-weight:700;">
        {html.escape(severity.upper())}
      </span>
      <h2 style="margin:10px 0 4px 0;font-size:18px;color:#f8fafc;">
        FileGuard Security Alert: {html.escape(readable_type)}
      </h2>
      <div style="font-size:12px;color:#94a3b8;">Alert #{html.escape(str(alert_id))} &bull; {html.escape(timestamp)}</div>
    </div>
    <div style="padding:18px 22px;">
      <table style="width:100%;border-collapse:collapse;font-size:13px;">
        <tr><td style="padding:6px 10px;color:#94a3b8;width:140px;">Target Path</td><td style="padding:6px 10px;font-family:monospace;">{html.escape(file_path)}</td></tr>
        {old_path_row}
        <tr><td style="padding:6px 10px;color:#94a3b8;">Original SHA-256</td><td style="padding:6px 10px;font-family:monospace;word-break:break-all;">{html.escape(str(original_hash))}</td></tr>
        <tr><td style="padding:6px 10px;color:#94a3b8;">Current SHA-256</td><td style="padding:6px 10px;font-family:monospace;word-break:break-all;">{html.escape(str(current_hash))}</td></tr>
      </table>
      <div style="margin-top:16px;padding:12px 14px;background:#0b1220;border:1px solid #1e293b;border-radius:6px;font-size:13px;">
        <strong style="color:#38bdf8;">Details:</strong><br/>
        {html.escape(details)}
      </div>
    </div>
    <div style="padding:12px 22px;background:#111827;border-top:1px solid #1e293b;font-size:12px;color:#94a3b8;">
      FileGuard File Integrity Monitoring System &bull; Automated Security Notification
    </div>
  </div>
</body>
</html>"""
    return subject, plain_body, html_body


def render_test_email(recipient: str) -> Tuple[str, str, str]:
    """Build a test notification message to verify SMTP configuration."""
    subject = "[FileGuard] SMTP Notification Configuration Test"
    plain_body = (
        "This is a test notification from FileGuard File Integrity Monitoring System.\n"
        f"Configured recipient: {recipient}\n"
        "SMTP alert delivery is functioning properly."
    )
    html_body = (
        "<p>This is a test notification from <strong>FileGuard File Integrity Monitoring System</strong>.</p>"
        f"<p>Configured recipient: <code>{html.escape(recipient)}</code></p>"
    )
    return subject, plain_body, html_body
