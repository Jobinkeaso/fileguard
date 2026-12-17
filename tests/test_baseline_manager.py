"""Unit tests for integrity.baseline_manager."""

from __future__ import annotations

from pathlib import Path

import pytest

from monitoring import DirectoryMonitor

from integrity.baseline_manager import (
    ActorContext,
    AuthorizationError,
    BaselineAlreadyExistsError,
    BaselineManager,
    BaselineRecord,
    CallbackBaselineStore,
)
from integrity.hash_engine import HashEngine


def test_admin_only_authorization_and_no_silent_overwrite(tmp_path: Path) -> None:
    target = tmp_path / "config.ini"
    target.write_text("mode=secure", encoding="utf-8")

    admin = ActorContext(username="sec_admin", role="admin")
    viewer = ActorContext(username="soc_viewer", role="viewer")

    manager = BaselineManager(hash_engine=HashEngine(allowed_roots=[tmp_path]))

    with pytest.raises(AuthorizationError):
        manager.create_baseline(target, actor=viewer)

    v1 = manager.create_baseline(target, actor=admin, notes="Initial release")
    assert v1.version == 1
    assert v1.is_current is True
    assert v1.approved_by == "sec_admin"

    # Modify file on disk and ensure it cannot be silently re-baselined
    target.write_text("mode=tampered", encoding="utf-8")
    with pytest.raises(BaselineAlreadyExistsError):
        manager.create_baseline(target, actor=admin)

    # Viewer cannot approve baseline changes
    with pytest.raises(AuthorizationError):
        manager.approve_baseline_change(target, actor=viewer)

    # Current baseline must still reflect the original trusted v1 hash
    current = manager.get_current_baseline(target)
    assert current is not None
    assert current.sha256_hash == v1.sha256_hash

    # Authorized admin approves the change -> v2 created, v1 archived in history
    v2 = manager.approve_baseline_change(
        target, actor=admin, notes="Approved maintenance change"
    )
    assert v2.version == 2
    assert v2.is_current is True
    assert v2.sha256_hash != v1.sha256_hash

    history = manager.get_baseline_history(target)
    assert len(history) == 2
    assert history[0].version == 1
    assert history[0].is_current is False
    assert history[1].version == 2
    assert history[1].is_current is True


def test_initialize_from_directory_monitor_and_callback_store(tmp_path: Path) -> None:
    watched_dir = tmp_path / "watched"
    sub_dir = watched_dir / "nested"
    sub_dir.mkdir(parents=True)
    f1 = watched_dir / "a.txt"
    f2 = sub_dir / "b.txt"
    f1.write_text("alpha", encoding="utf-8")
    f2.write_text("beta", encoding="utf-8")

    # Simulate Member 3 plain dict/function database interface
    db_rows: dict[str, list[dict]] = {}

    def save_fn(rec: BaselineRecord):
        rows = db_rows.setdefault(rec.file_path, [])
        for r in rows:
            r["is_current"] = False
        row_dict = rec.to_dict()
        row_dict["version"] = len(rows) + 1
        row_dict["is_current"] = True
        rows.append(row_dict)
        return row_dict

    def get_current_fn(file_path: str):
        for r in reversed(db_rows.get(file_path, [])):
            if r["is_current"]:
                return r
        return None

    def get_history_fn(file_path: str):
        return list(db_rows.get(file_path, []))

    def list_current_fn():
        out = []
        for rows in db_rows.values():
            for r in reversed(rows):
                if r["is_current"]:
                    out.append(r)
                    break
        return out

    store = CallbackBaselineStore(
        save_baseline_fn=save_fn,
        get_current_baseline_fn=get_current_fn,
        get_baseline_history_fn=get_history_fn,
        list_current_baselines_fn=list_current_fn,
    )

    monitor = DirectoryMonitor(allowed_roots=[tmp_path])
    monitor.add_directory(watched_dir, recursive=True)

    admin = ActorContext(username="admin", role="admin")
    manager = BaselineManager(
        store=store, hash_engine=HashEngine(allowed_roots=[tmp_path])
    )
    created, errors = manager.initialize_from_directory_monitor(monitor, actor=admin)

    assert errors == []
    assert len(created) == 2
    assert len(manager.list_current_baselines()) == 2
