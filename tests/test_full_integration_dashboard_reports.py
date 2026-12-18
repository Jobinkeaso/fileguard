"""End-to-end integration tests for Module 6 (Dashboard, Chart.js Analytics, PDF Reports, & Full Stack)."""

from __future__ import annotations

import smtplib
import time
from pathlib import Path
from typing import Any, List

import pytest

from app import create_app, get_runtime


@pytest.fixture()
def full_stack_env(tmp_path: Path, monkeypatch):
    monitored_root = tmp_path / "monitored_workspace"
    monitored_root.mkdir()
    reports_dir = tmp_path / "reports"
    db_path = tmp_path / "fileguard_full.db"

    sent_emails: List[Any] = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=15):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def ehlo(self):
            pass

        def starttls(self):
            pass

        def login(self, user, pw):
            pass

        def send_message(self, msg):
            sent_emails.append(msg)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)

    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "REPORTS_DIR": reports_dir,
            "ALLOWED_MONITOR_ROOTS": [monitored_root],
            "AUTO_START_MONITORING": False,
            "AUTO_START_SCHEDULER": False,
            "DEBOUNCE_SECONDS": 0.05,
            "SMTP_ENABLED": True,
            "SMTP_HOST": "smtp.example.org",
            "SMTP_PORT": 587,
            "SMTP_USE_TLS": True,
            "SMTP_USERNAME": "alerts@example.org",
            "SMTP_PASSWORD": "env-password",
            "SMTP_FROM": "fileguard@example.org",
            "SMTP_TO": "soc@example.org",
            "SMTP_MIN_SEVERITY": "Critical",
        }
    )
    yield app, monitored_root, reports_dir, sent_emails
    get_runtime(app).shutdown()


def test_complete_end_to_end_integration_dashboard_charts_and_pdf(
    full_stack_env,
) -> None:
    app, monitored_root, reports_dir, sent_emails = full_stack_env
    configs = monitored_root / "configs"
    configs.mkdir()
    cfg_file = configs / "app.json"
    cfg_file.write_text('{"mode":"strict"}', encoding="utf-8")

    admin_client = app.test_client()
    viewer_client = app.test_client()

    # 1. Authentication (Admin & Viewer)
    assert (
        admin_client.post(
            "/login",
            json={"username": "admin", "password": "FileGuard!Admin2026"},
        ).status_code
        == 200
    )
    assert (
        viewer_client.post(
            "/login",
            json={"username": "analyst", "password": "FileGuard!Viewer2026"},
        ).status_code
        == 200
    )

    # 2. Browser redirect on `/` with Accept: text/html
    browser_root = admin_client.get("/", headers={"Accept": "text/html"})
    assert browser_root.status_code == 302
    assert "/dashboard" in browser_root.headers["Location"]

    # 3. Add monitored directory & start Watchdog monitoring
    add_dir = admin_client.post(
        "/api/directories",
        json={"path": str(configs), "label": "Configs", "recursive": True},
    )
    assert add_dir.status_code == 201
    assert add_dir.get_json()["baselined_files"] == 1
    assert admin_client.post("/api/monitoring/start").status_code == 200
    time.sleep(0.2)

    # 4. Trigger real-time file modification + suspicious file creation -> SHA-256 verification + Alert + Email
    cfg_file.write_text('{"mode":"tampered"}', encoding="utf-8")
    rogue_file = configs / "payload.ps1"
    rogue_file.write_text("Write-Host 'alert'", encoding="utf-8")

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        events = admin_client.get("/api/events").get_json()["events"]
        if any(e["severity"] == "Critical" for e in events) and len(sent_emails) >= 1:
            break
        time.sleep(0.05)

    # Run explicit verification pass to sync state cleanly
    verify_res = admin_client.post("/api/integrity/verify").get_json()
    assert verify_res["violations"] >= 1
    assert verify_res["unbaselined"] >= 1
    assert len(sent_emails) >= 1

    # 5. Test SMTP test endpoint
    smtp_test = admin_client.post("/api/notifications/test", json={})
    assert smtp_test.status_code == 200
    assert smtp_test.get_json()["sent"] is True

    # 6. Verify Dashboard Statistics & all 5 Chart.js datasets
    stats = admin_client.get("/api/dashboard/stats").get_json()
    assert stats["kpis"]["total_monitored_folders"] == 1
    assert stats["kpis"]["total_monitored_files"] >= 2
    assert stats["kpis"]["modified_files"] >= 1
    assert stats["kpis"]["newly_created_files"] >= 1
    assert stats["kpis"]["critical_alerts"] >= 1
    assert stats["kpis"]["monitoring_service_status"] == "running"
    assert stats["audit_chain"]["valid"] is True

    charts = stats["charts"]
    assert set(charts.keys()) == {
        "file_activity",
        "alert_severity",
        "daily_trends",
        "integrity_status",
        "directory_activity",
    }
    assert len(charts["daily_trends"]["labels"]) == 14

    # 7. Verify all 9 sidebar pages render cleanly for Admin
    for route in (
        "/dashboard",
        "/monitoring",
        "/directories",
        "/alerts",
        "/integrity",
        "/activity-logs",
        "/reports",
        "/users",
        "/settings",
    ):
        resp = admin_client.get(route)
        assert resp.status_code == 200, f"Failed rendering {route}"

    # Verify Admin-only UI links are hidden from Viewer and /users returns 403
    viewer_dash = viewer_client.get("/dashboard").get_data(as_text=True)
    assert "User Management" not in viewer_dash
    assert viewer_client.get("/users").status_code == 403
    assert viewer_client.post("/api/reports/generate", json={}).status_code == 403

    # 8. Generate PDF report via ReportLab & verify Viewer can download it
    gen_resp = admin_client.post("/api/reports/generate", json={})
    assert gen_resp.status_code == 201
    report_meta = gen_resp.get_json()["report"]
    pdf_file = reports_dir / report_meta["filename"]
    assert pdf_file.exists()
    assert pdf_file.read_bytes().startswith(b"%PDF-")

    list_resp = viewer_client.get("/api/reports")
    assert list_resp.status_code == 200
    assert list_resp.get_json()["count"] == 1

    dl_resp = viewer_client.get(f"/api/reports/download/{report_meta['filename']}")
    assert dl_resp.status_code == 200
    assert dl_resp.data.startswith(b"%PDF-")

    # Path traversal on report download must fail
    assert viewer_client.get("/api/reports/download/..%2Fsecret.pdf").status_code == 400

    # 9. Verify audit chain intact after full workflow
    assert admin_client.get("/api/audit-logs/verify").get_json()["valid"] is True
    assert admin_client.post("/api/monitoring/stop").status_code == 200
