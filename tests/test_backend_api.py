"""Unit and API integration tests for Module 3 Flask backend (app/__init__.py, routes.py, api.py)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from app import create_app, get_runtime


@pytest.fixture()
def client_and_env(tmp_path: Path):
    allowed_root = tmp_path / "monitored"
    allowed_root.mkdir()
    db_path = tmp_path / "backend_test.db"

    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": db_path,
            "ALLOWED_MONITOR_ROOTS": [allowed_root],
            "AUTO_START_MONITORING": False,
            "AUTO_START_SCHEDULER": False,
            "DEBOUNCE_SECONDS": 0.05,
        }
    )
    client = app.test_client()
    yield app, client, allowed_root
    get_runtime(app).shutdown()


def _login(client, username: str, password: str):
    return client.post("/login", json={"username": username, "password": password})


def test_auth_rbac_and_health_endpoints(client_and_env) -> None:
    app, client, _ = client_and_env

    # Public routes
    root_resp = client.get("/")
    assert root_resp.status_code == 200
    assert root_resp.get_json()["status"] == "running"

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.get_json()["audit_chain_valid"] is True

    # Protected APIs reject anonymous callers
    assert client.get("/api/dashboard/stats").status_code == 401
    assert client.get("/api/directories").status_code == 401

    # Invalid login rejected
    bad_login = _login(client, "admin", "wrong")
    assert bad_login.status_code == 401

    # Viewer login succeeds, can read, but cannot mutate
    viewer_resp = _login(client, "analyst", "FileGuard!Viewer2026")
    assert viewer_resp.status_code == 200
    assert client.get("/api/dashboard/stats").status_code == 200
    assert (
        client.post("/api/directories", json={"path": "anything"}).status_code == 403
    )
    assert client.post("/api/integrity/verify").status_code == 403
    assert client.get("/api/users").status_code == 403

    client.post("/logout")
    assert client.get("/me").status_code == 401


def test_full_backend_api_workflow_directories_files_events_audit(
    client_and_env, tmp_path: Path
) -> None:
    app, client, allowed_root = client_and_env
    project_dir = allowed_root / "configs"
    project_dir.mkdir()
    target_file = project_dir / "settings.json"
    target_file.write_text('{"secure": true}', encoding="utf-8")

    # Login as admin
    assert _login(client, "admin", "FileGuard!Admin2026").status_code == 200

    # Reject outside-root directory traversal
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    assert (
        client.post("/api/directories", json={"path": str(outside_dir)}).status_code
        == 400
    )
    assert (
        client.post("/api/directories", json={"path": f"{allowed_root}\\..\\outside"}).status_code
        == 400
    )

    # Add authorized directory -> baselines existing file automatically
    add_resp = client.post(
        "/api/directories",
        json={"path": str(project_dir), "label": "App Configs", "recursive": True},
    )
    assert add_resp.status_code == 201
    add_data = add_resp.get_json()
    assert add_data["baselined_files"] == 1
    dir_id = add_data["directory"]["id"]

    # Retrieve directories & monitored files
    dirs_resp = client.get("/api/directories")
    assert dirs_resp.status_code == 200
    assert dirs_resp.get_json()["count"] == 1

    files_resp = client.get("/api/files?status=verified&search=settings")
    assert files_resp.status_code == 200
    files_data = files_resp.get_json()
    assert files_data["count"] == 1
    file_id = files_data["files"][0]["id"]

    # Start monitoring, tamper file on disk, trigger verification & inspect events
    assert client.post("/api/monitoring/start").status_code == 200
    target_file.write_text('{"secure": false}', encoding="utf-8")
    time.sleep(0.25)

    verify_resp = client.post("/api/integrity/verify")
    assert verify_resp.status_code == 200
    verify_json = verify_resp.get_json()
    assert verify_json["violations"] == 1

    # Check integrity status & dashboard stats
    status_resp = client.get("/api/integrity/status")
    assert status_resp.status_code == 200
    assert status_resp.get_json()["overall_status"] == "compromised"

    stats_resp = client.get("/api/dashboard/stats")
    assert stats_resp.status_code == 200
    stats_json = stats_resp.get_json()
    assert stats_json["monitored_directories"] == 1
    assert stats_json["monitored_files"] == 1
    assert stats_json["security_events_total"] >= 1
    assert stats_json["audit_chain"]["valid"] is True

    # Retrieve & resolve security event
    events_resp = client.get("/api/events?severity=Critical")
    assert events_resp.status_code == 200
    events_list = events_resp.get_json()["events"]
    assert len(events_list) >= 1
    ev_id = events_list[0]["id"]

    patch_ev = client.patch(f"/api/events/{ev_id}", json={"status": "resolved"})
    assert patch_ev.status_code == 200
    assert patch_ev.get_json()["event"]["status"] == "resolved"

    # Admin approves updated baseline -> file returns to verified
    approve_resp = client.post(
        "/api/baselines/approve",
        json={"file_id": file_id, "notes": "Verified intentional change"},
    )
    assert approve_resp.status_code == 200
    assert approve_resp.get_json()["baseline"]["version"] == 2

    file_detail = client.get(f"/api/files/{file_id}").get_json()
    assert len(file_detail["baseline_history"]) == 2

    # Audit logs & chain verification
    audit_resp = client.get("/api/audit-logs")
    assert audit_resp.status_code == 200
    assert audit_resp.get_json()["chain_verification"]["valid"] is True

    # Settings & user management
    assert (
        client.put("/api/settings", json={"verification_interval_seconds": "30"}).status_code
        == 200
    )
    assert (
        client.post(
            "/api/users",
            json={
                "username": "auditor",
                "email": "auditor@fileguard.local",
                "password": "Auditor!Pass2026",
                "role": "viewer",
            },
        ).status_code
        == 201
    )

    # Remove directory
    del_resp = client.delete(f"/api/directories/{dir_id}")
    assert del_resp.status_code == 200
    assert client.get("/api/directories").get_json()["count"] == 0
    assert client.post("/api/monitoring/stop").status_code == 200
