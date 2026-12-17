"""Unit tests for Module 3 SQLite database schema, CRUD, audit chain, and Module 2 store."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from config import build_config
from database import (
    SQLiteBaselineStore,
    add_monitored_directory,
    append_audit_log,
    create_user,
    delete_monitored_file,
    delete_security_event,
    delete_user,
    get_all_settings,
    get_dashboard_statistics,
    get_integrity_status_summary,
    get_monitored_file_by_path,
    get_setting,
    init_database,
    insert_security_event,
    list_audit_logs,
    list_monitored_directories,
    list_monitored_files,
    list_security_events,
    list_users,
    record_verification_result,
    remove_monitored_directory,
    set_setting,
    update_monitored_directory,
    update_security_event_status,
    update_user,
    upsert_monitored_file,
    verify_audit_chain,
    verify_user_credentials,
)
from database.db import execute_write
from integrity import ActorContext, BaselineManager, HashEngine, IntegrityChecker


EXPECTED_TABLES = {
    "Users",
    "Monitored_Files",
    "Monitored_Directories",
    "File_Baselines",
    "Security_Events",
    "Audit_Logs",
    "Application_Settings",
}


def test_init_database_creates_all_seven_tables_and_bootstrap_users(tmp_path: Path) -> None:
    db_path = tmp_path / "fileguard_test.db"
    cfg = build_config({"DATABASE_PATH": db_path})
    init_database(db_path, config=cfg)
    # Second call must remain idempotent
    init_database(db_path, config=cfg)

    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    table_names = {r[0] for r in rows}
    assert EXPECTED_TABLES.issubset(table_names)

    users = list_users(db_path)
    assert len(users) == 2
    assert {u["role"] for u in users} == {"admin", "viewer"}
    assert verify_user_credentials(db_path, "admin", cfg.BOOTSTRAP_ADMIN_PASSWORD) is not None
    assert verify_user_credentials(db_path, "admin", "wrong-password") is None
    assert verify_audit_chain(db_path)["valid"] is True


def test_crud_search_filter_and_foreign_key_cascade(tmp_path: Path) -> None:
    db_path = tmp_path / "crud.db"
    init_database(db_path)

    # Users CRUD
    new_user = create_user(db_path, "operator", "op@fileguard.local", "StrongPass!99", "viewer")
    updated_user = update_user(db_path, new_user["id"], role="admin", is_active=False)
    assert updated_user is not None
    assert updated_user["role"] == "admin"
    assert updated_user["is_active"] == 0
    assert len(list_users(db_path, search="operator")) == 1
    assert delete_user(db_path, new_user["id"]) is True

    # Directories & Files CRUD + cascade delete
    watched = tmp_path / "watched"
    watched.mkdir()
    d = add_monitored_directory(db_path, str(watched), label="Critical Configs", recursive=True)
    assert update_monitored_directory(db_path, d["id"], label="Core Configs")["label"] == "Core Configs"
    assert len(list_monitored_directories(db_path, search="Core")) == 1

    f_path = watched / "app.json"
    f_path.write_text('{"env":"prod"}', encoding="utf-8")
    mf = upsert_monitored_file(
        db_path,
        file_path=str(f_path),
        file_size=14,
        integrity_status="verified",
        current_hash="a" * 64,
    )
    assert mf["directory_id"] == d["id"]
    assert len(list_monitored_files(db_path, integrity_status="verified", search="app")) == 1

    # Events CRUD
    ev = insert_security_event(
        db_path,
        event_type="modified",
        severity="Critical",
        file_path=str(f_path),
        details="Unexpected modification",
    )
    assert len(list_security_events(db_path, severity="Critical", status="open")) == 1
    resolved = update_security_event_status(db_path, ev["id"], "resolved", resolved_by=1)
    assert resolved is not None and resolved["status"] == "resolved"
    assert delete_security_event(db_path, ev["id"]) is True

    # Settings CRUD
    set_setting(db_path, "custom_flag", "enabled", description="Test setting")
    assert get_setting(db_path, "custom_flag") == "enabled"
    assert "custom_flag" in get_all_settings(db_path)

    # Removing directory cascades to Monitored_Files
    assert remove_monitored_directory(db_path, d["id"]) is True
    assert get_monitored_file_by_path(db_path, str(f_path)) is None

    # Standalone file delete
    orphan = upsert_monitored_file(db_path, str(tmp_path / "orphan.txt"))
    assert delete_monitored_file(db_path, orphan["id"]) is True


def test_sqlite_baseline_store_and_audit_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "integration.db"
    init_database(db_path)

    watched = tmp_path / "root"
    watched.mkdir()
    sample = watched / "policy.txt"
    sample.write_text("trusted-v1", encoding="utf-8")

    store = SQLiteBaselineStore(db_path)
    engine = HashEngine(allowed_roots=[tmp_path])
    manager = BaselineManager(store=store, hash_engine=engine)
    checker = IntegrityChecker(
        baseline_manager=manager,
        hash_engine=engine,
        persist_result_fn=lambda res: record_verification_result(db_path, res),
    )

    admin = ActorContext(username="admin", role="admin")
    v1 = manager.create_baseline(sample, actor=admin, notes="v1")
    assert v1.version == 1

    # Tamper on disk -> IntegrityChecker persists violation to Monitored_Files & Security_Events
    sample.write_text("tampered-v1", encoding="utf-8")
    res = checker.verify_file(sample)
    assert res.integrity_status == "violation"

    stats = get_dashboard_statistics(db_path)
    assert stats["file_status_counts"]["violation"] == 1
    assert stats["events_by_severity"]["Critical"] == 1
    assert get_integrity_status_summary(db_path)["overall_status"] == "compromised"

    # Admin approves v2 -> history retains v1 & v2
    v2 = manager.approve_baseline_change(sample, actor=admin, notes="v2 approved")
    assert v2.version == 2
    assert len(store.get_baseline_history(str(sample.resolve()))) == 2

    # Audit log chain tamper detection
    entry = append_audit_log(db_path, "admin", "test_action", details="Original details")
    assert verify_audit_chain(db_path)["valid"] is True
    assert len(list_audit_logs(db_path, action="test_action")) == 1

    # Simulate direct SQL tampering of Audit_Logs
    execute_write(
        db_path,
        "UPDATE Audit_Logs SET details = 'Forged details' WHERE id = ?",
        (entry["id"],),
    )
    verification = verify_audit_chain(db_path)
    assert verification["valid"] is False
    assert verification["broken_at_id"] == entry["id"]
