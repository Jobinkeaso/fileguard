"""Unit and integration tests for integrity.integrity_checker."""

from __future__ import annotations

import time
from pathlib import Path
from typing import List

from monitoring import DirectoryMonitor, EventProcessor, FileWatcher

from integrity.baseline_manager import ActorContext, BaselineManager
from integrity.hash_engine import HashEngine
from integrity.integrity_checker import (
    ChangeType,
    IntegrityChecker,
    IntegrityStatus,
    VerificationResult,
)

CONTRACT_KEYS = {
    "file_path",
    "original_hash",
    "current_hash",
    "integrity_status",
    "verification_time",
    "change_type",
}


def test_verification_result_contract_and_all_change_states(tmp_path: Path) -> None:
    watched = tmp_path / "monitored"
    watched.mkdir()

    ok_file = watched / "clean.txt"
    mod_file = watched / "modified.txt"
    del_file = watched / "deleted.txt"
    ok_file.write_text("unchanged", encoding="utf-8")
    mod_file.write_text("original", encoding="utf-8")
    del_file.write_text("will vanish", encoding="utf-8")

    admin = ActorContext(username="admin", role="admin")
    engine = HashEngine(allowed_roots=[tmp_path])
    manager = BaselineManager(hash_engine=engine)

    monitor = DirectoryMonitor(allowed_roots=[tmp_path])
    monitor.add_directory(watched, recursive=True)
    manager.initialize_from_directory_monitor(monitor, actor=admin)

    persisted: List[VerificationResult] = []
    checker = IntegrityChecker(
        baseline_manager=manager,
        persist_result_fn=persisted.append,
    )

    # Introduce changes: modify, delete, and create an unbaselined file
    mod_file.write_text("tampered!", encoding="utf-8")
    del_file.unlink()
    new_file = watched / "rogue.ps1"
    new_file.write_text("Write-Host 'test'", encoding="utf-8")

    summary = checker.verify_all(directory_monitor=monitor)
    assert summary.total_checked == 4
    assert summary.verified == 1
    assert summary.violations == 1
    assert summary.missing == 1
    assert summary.unbaselined == 1
    assert summary.access_errors == 0
    assert len(persisted) == 4

    by_path = {r.file_path: r for r in summary.results}

    ok_res = by_path[str(ok_file.resolve())]
    assert set(ok_res.to_dict().keys()) == CONTRACT_KEYS
    assert ok_res.integrity_status == IntegrityStatus.VERIFIED
    assert ok_res.change_type == ChangeType.NONE
    assert ok_res.original_hash == ok_res.current_hash

    mod_res = by_path[str(mod_file.resolve())]
    assert mod_res.integrity_status == IntegrityStatus.VIOLATION
    assert mod_res.change_type == ChangeType.MODIFIED
    assert mod_res.original_hash != mod_res.current_hash

    del_res = by_path[str(del_file.resolve())]
    assert del_res.integrity_status == IntegrityStatus.MISSING
    assert del_res.change_type == ChangeType.MISSING
    assert del_res.original_hash is not None
    assert del_res.current_hash is None

    new_res = by_path[str(new_file.resolve())]
    assert new_res.integrity_status == IntegrityStatus.UNBASELINED
    assert new_res.change_type == ChangeType.CREATED
    assert new_res.original_hash is None
    assert new_res.current_hash is not None

    # Round-trip contract check
    assert VerificationResult.from_dict(mod_res.to_dict()).to_dict() == mod_res.to_dict()


def test_realtime_integration_with_module1_file_watcher(tmp_path: Path) -> None:
    watched = tmp_path / "realtime"
    watched.mkdir()
    target = watched / "secret.cfg"
    target.write_text("allow=false", encoding="utf-8")

    admin = ActorContext(username="admin", role="admin")
    engine = HashEngine(allowed_roots=[tmp_path])
    manager = BaselineManager(hash_engine=engine)
    manager.create_baseline(target, actor=admin)

    checker = IntegrityChecker(baseline_manager=manager)
    results: List[VerificationResult] = []
    checker.subscribe(results.append)

    processor = EventProcessor(debounce_seconds=0.1, async_dispatch=True)
    watcher = FileWatcher(event_processor=processor, allowed_roots=[tmp_path])
    watcher.add_directory(watched, recursive=True)
    watcher.subscribe(checker.handle_monitoring_event)

    with watcher:
        time.sleep(0.2)
        target.write_text("allow=true", encoding="utf-8")

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if any(
                r.integrity_status == IntegrityStatus.VIOLATION
                and r.change_type == ChangeType.MODIFIED
                for r in results
            ):
                break
            time.sleep(0.05)

        assert any(
            r.file_path == str(target.resolve())
            and r.integrity_status == IntegrityStatus.VIOLATION
            and r.change_type == ChangeType.MODIFIED
            for r in results
        )

        # Rename tracked file and verify RENAMED violation carries original baseline hash
        renamed = watched / "secret_renamed.cfg"
        target.rename(renamed)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if any(
                r.integrity_status == IntegrityStatus.VIOLATION
                and r.change_type == ChangeType.RENAMED
                for r in results
            ):
                break
            time.sleep(0.05)

        rename_hits = [r for r in results if r.change_type == ChangeType.RENAMED]
        assert len(rename_hits) >= 1
        assert rename_hits[0].file_path == str(renamed.resolve())
        assert rename_hits[0].original_hash is not None
