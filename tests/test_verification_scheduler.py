"""Unit tests for integrity.verification_scheduler."""

from __future__ import annotations

import time
from pathlib import Path
from typing import List

from monitoring import DirectoryMonitor

from integrity.baseline_manager import ActorContext, BaselineManager
from integrity.hash_engine import HashEngine
from integrity.integrity_checker import IntegrityChecker, IntegrityStatus, VerificationSummary
from integrity.verification_scheduler import VerificationScheduler


def test_verification_scheduler_periodic_runs_and_detection(tmp_path: Path) -> None:
    watched = tmp_path / "scheduled"
    watched.mkdir()
    doc = watched / "policy.txt"
    doc.write_text("strict", encoding="utf-8")

    admin = ActorContext(username="admin", role="admin")
    engine = HashEngine(allowed_roots=[tmp_path])
    manager = BaselineManager(hash_engine=engine)
    monitor = DirectoryMonitor(allowed_roots=[tmp_path])
    monitor.add_directory(watched)
    manager.initialize_from_directory_monitor(monitor, actor=admin)

    checker = IntegrityChecker(baseline_manager=manager)
    summaries: List[VerificationSummary] = []

    scheduler = VerificationScheduler(
        integrity_checker=checker,
        interval_seconds=0.2,
        directory_monitor=monitor,
    )
    scheduler.subscribe(summaries.append)

    with scheduler:
        assert scheduler.get_status().running is True
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and len(summaries) < 1:
            time.sleep(0.05)
        assert len(summaries) >= 1
        assert summaries[0].verified == 1

        # Modify file and wait for next periodic scan
        doc.write_text("modified", encoding="utf-8")
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if any(s.violations >= 1 for s in summaries):
                break
            time.sleep(0.05)

        assert any(
            s.violations == 1
            and s.results[0].integrity_status == IntegrityStatus.VIOLATION
            for s in summaries
        )

    assert scheduler.get_status().running is False
    assert scheduler.get_status().runs_completed >= 2
