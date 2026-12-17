"""Unit and integration tests for Module 5 (Alerts, Audit Hash-Chain, & SMTP Notifications)."""

from __future__ import annotations

import smtplib
from pathlib import Path
from typing import Any, List

import pytest

from alerts import (
    AlertHistoryService,
    AlertManager,
    Severity,
    SeverityRules,
    classify_alert_severity,
    meets_severity_threshold,
)
from audit import AuditLogger, AuditVerifier, HASH_CHAIN_SECURITY_NOTE
from database import init_database
from database.db import execute_write
from integrity import ActorContext, BaselineManager, HashEngine, IntegrityChecker
from monitoring import EventType, FileEvent
from notifications import (
    EmailNotificationService,
    SMTPConfig,
    render_alert_email,
)
from security import PermissionDeniedError, Role


def test_severity_classification_rules_and_thresholds() -> None:
    rules = SeverityRules(
        suspicious_extensions=frozenset({".ps1", ".exe"}),
        critical_path_keywords=("secret", ".env"),
        event_overrides={"custom_ping": Severity.LOW},
    )

    assert classify_alert_severity(
        "integrity_violation", "C:/app/data.txt", has_baseline=True, integrity_status="violation", rules=rules
    ) == Severity.CRITICAL
    assert classify_alert_severity(
        "deleted", "C:/app/data.txt", has_baseline=True, integrity_status="missing", rules=rules
    ) == Severity.CRITICAL
    assert classify_alert_severity(
        "service_interrupted", "FileWatcher", rules=rules
    ) == Severity.CRITICAL
    assert classify_alert_severity(
        "unauthorized_baseline_attempt", "C:/app/data.txt", rules=rules
    ) == Severity.CRITICAL
    assert classify_alert_severity(
        "created", "C:/app/dropper.ps1", integrity_status="unbaselined", rules=rules
    ) == Severity.HIGH
    assert classify_alert_severity(
        "created", "C:/app/notes.txt", integrity_status="unbaselined", rules=rules
    ) == Severity.MEDIUM
    assert classify_alert_severity(
        "service_started", "FileWatcher", rules=rules
    ) == Severity.LOW
    assert classify_alert_severity("custom_ping", "x", rules=rules) == Severity.LOW

    assert meets_severity_threshold(Severity.CRITICAL, Severity.CRITICAL) is True
    assert meets_severity_threshold(Severity.HIGH, Severity.CRITICAL) is False
    assert meets_severity_threshold(Severity.HIGH, Severity.HIGH) is True


def test_alert_manager_history_acknowledgement_and_rbac(tmp_path: Path) -> None:
    db_path = tmp_path / "alerts.db"
    init_database(db_path)

    watched = tmp_path / "watched"
    watched.mkdir()
    doc = watched / "app.cfg"
    doc.write_text("trusted=1", encoding="utf-8")

    admin_user = {"id": 1, "username": "admin", "role": Role.ADMIN, "is_active": 1}
    viewer_user = {"id": 2, "username": "analyst", "role": Role.VIEWER, "is_active": 1}

    sent_emails: List[dict] = []

    class StubEmailService:
        config = SMTPConfig(enabled=True, min_severity=Severity.CRITICAL)

        def send_alert(self, alert: dict, recipient_override=None):
            sent_emails.append(alert)

        def send_alert_async(self, alert: dict, recipient_override=None):
            sent_emails.append(alert)

    alert_mgr = AlertManager(
        db_path=db_path,
        email_service=StubEmailService(),
        async_email=False,
    )
    history = AlertHistoryService(db_path=db_path)

    # Connect Member 2 IntegrityChecker -> Member 5 AlertManager
    engine = HashEngine(allowed_roots=[tmp_path])
    baseline_mgr = BaselineManager(hash_engine=engine)
    baseline_mgr.create_baseline(doc, actor=ActorContext("admin", "admin"))
    checker = IntegrityChecker(
        baseline_manager=baseline_mgr,
        hash_engine=engine,
        persist_result_fn=alert_mgr.handle_verification_result,
    )

    # Verified state does not raise an alert
    assert checker.verify_file(doc).integrity_status == "verified"
    assert history.get_alert_summary()["total_alerts"] == 0

    # Tamper file -> Critical alert + Critical email dispatched
    doc.write_text("trusted=0", encoding="utf-8")
    checker.verify_file(doc)
    assert len(sent_emails) == 1
    assert sent_emails[0]["severity"] == Severity.CRITICAL

    # Member 1 service interruption -> Critical alert + email
    alert_mgr.handle_monitoring_event(
        FileEvent(
            event_id="svc-int-1",
            event_type=EventType.SERVICE_INTERRUPTED,
            file_name="FileWatcher",
            file_path="FileWatcher",
            old_path=None,
            timestamp="2026-12-17T07:30:00Z",
            file_size=None,
            details="Watchdog observer stopped unexpectedly.",
        )
    )
    assert len(sent_emails) == 2

    # Unauthorized baseline update attempt -> Critical alert + audit record
    unauth_alert = alert_mgr.record_unauthorized_baseline_attempt(
        actor_username="analyst",
        file_path=str(doc),
        actor_id=2,
        ip_address="127.0.0.1",
    )
    assert unauth_alert.severity == Severity.CRITICAL
    assert len(sent_emails) == 3

    # Viewer can read history, cannot acknowledge/resolve
    crit_list = history.get_recent_critical_alerts(actor=viewer_user)
    assert len(crit_list) == 3
    with pytest.raises(PermissionDeniedError):
        alert_mgr.acknowledge_alert(crit_list[0]["id"], actor=viewer_user)

    # Admin acknowledges and resolves alert
    ack = alert_mgr.acknowledge_alert(crit_list[0]["id"], actor=admin_user)
    assert ack is not None and ack["status"] == "acknowledged"
    res = alert_mgr.resolve_alert(crit_list[0]["id"], actor=admin_user)
    assert res is not None and res["status"] == "resolved"

    summary = history.get_alert_summary()
    assert summary["by_status"]["resolved"] == 1
    assert summary["open_alerts"] == 2


def test_audit_logger_activities_and_hash_chain_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    init_database(db_path)

    logger = AuditLogger(db_path)
    verifier = AuditVerifier(db_path)
    admin = {"id": 1, "username": "admin"}

    r1 = logger.log_login("admin", user_id=1, success=True, ip_address="127.0.0.1")
    r2 = logger.log_monitoring_config_change(admin, "monitoring_started", "Started Watchdog")
    r3 = logger.log_directory_change(admin, added=True, directory_id=1, path="D:/Monitored")
    r4 = logger.log_baseline_change(admin, "baseline_created", "b-1", "D:/Monitored/a.txt")
    r5 = logger.log_user_management(admin, "user_created", 3, "Created viewer bob")
    r6 = logger.log_alert_acknowledgement(admin, alert_id=10, status="acknowledged")
    r7 = logger.log_setting_change(admin, ["verification_interval_seconds"])
    r8 = logger.log_logout("admin", user_id=1, ip_address="127.0.0.1")

    # Verify AuditRecord contract fields & hash linkage
    assert r2.previous_hash == r1.current_hash
    assert r8.previous_hash == r7.current_hash
    assert {"log_id", "timestamp", "user_id", "username", "activity", "details", "previous_hash", "current_hash"}.issubset(
        r4.to_dict().keys()
    )

    report = verifier.verify()
    assert report.valid is True
    assert "administrator" in report.security_note.lower()
    assert HASH_CHAIN_SECURITY_NOTE == report.security_note

    # Tamper detection 1: modify middle record details
    execute_write(
        db_path,
        "UPDATE Audit_Logs SET details = 'TAMPERED' WHERE id = ?",
        (r4.log_id,),
    )
    bad_edit = verifier.verify()
    assert bad_edit.valid is False
    assert bad_edit.broken_at_id == r4.log_id

    # Tamper detection 2: delete a middle record (breaks prev_hash link on next row)
    db_path2 = tmp_path / "audit_delete.db"
    init_database(db_path2)
    logger2 = AuditLogger(db_path2)
    verifier2 = AuditVerifier(db_path2)
    rec_a = logger2.log_login("admin", user_id=1)
    rec_b = logger2.log_logout("admin", user_id=1)
    execute_write(db_path2, "DELETE FROM Audit_Logs WHERE id = ?", (rec_a.log_id,))
    bad_del = verifier2.verify()
    assert bad_del.valid is False
    assert bad_del.broken_at_id == rec_b.log_id


def test_smtp_email_service_env_config_templates_and_error_handling(
    monkeypatch,
) -> None:
    monkeypatch.setenv("SMTP_ENABLED", "true")
    monkeypatch.setenv("SMTP_HOST", "smtp.example.org")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USE_TLS", "true")
    monkeypatch.setenv("SMTP_USERNAME", "alerts@example.org")
    monkeypatch.setenv("SMTP_PASSWORD", "env-secret-pw")
    monkeypatch.setenv("SMTP_FROM", "fileguard@example.org")
    monkeypatch.setenv("SMTP_TO", "soc@example.org, lead@example.org")
    monkeypatch.setenv("SMTP_MIN_SEVERITY", "Critical")

    cfg = SMTPConfig.from_env()
    assert cfg.enabled is True
    assert cfg.host == "smtp.example.org"
    assert cfg.recipients == ("soc@example.org", "lead@example.org")
    assert cfg.password == "env-secret-pw"

    sent_messages: List[Any] = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=15):
            self.host = host
            self.port = port
            self.tls_started = False
            self.logged_in = None

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            pass

        def starttls(self):
            self.tls_started = True

        def login(self, user, pw):
            self.logged_in = (user, pw)

        def send_message(self, msg):
            sent_messages.append((msg, self.tls_started, self.logged_in))

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)

    service = EmailNotificationService(config=cfg)

    low_alert = {
        "id": 1,
        "severity": "Medium",
        "event_type": "created",
        "file_name": "note.txt",
        "file_path": "D:/watched/note.txt",
        "created_at": "2026-12-17T07:30:00Z",
        "details": "New text file.",
    }
    skip_res = service.send_alert(low_alert)
    assert skip_res.sent is False
    assert len(sent_messages) == 0

    crit_alert = {
        "id": 2,
        "severity": "Critical",
        "event_type": "integrity_violation",
        "file_name": "secret.env",
        "file_path": "D:/watched/secret.env",
        "original_hash": "a" * 64,
        "current_hash": "b" * 64,
        "created_at": "2026-12-17T07:31:00Z",
        "details": "SHA-256 mismatch detected.",
    }
    subj, text_body, html_body = render_alert_email(crit_alert)
    assert "[FileGuard CRITICAL]" in subj
    assert "secret.env" in text_body
    assert "CRITICAL" in html_body

    send_res = service.send_alert(crit_alert)
    assert send_res.sent is True
    assert len(sent_messages) == 1
    msg, tls_ok, creds = sent_messages[0]
    assert tls_ok is True
    assert creds == ("alerts@example.org", "env-secret-pw")
    assert msg["Subject"] == subj

    # SMTP failure must be handled gracefully without crashing
    class FailingSMTP:
        def __init__(self, *args, **kwargs):
            raise smtplib.SMTPConnectError(421, "Service unavailable")

    monkeypatch.setattr(smtplib, "SMTP", FailingSMTP)
    err_res = service.send_alert(crit_alert)
    assert err_res.sent is False
    assert err_res.error is not None
