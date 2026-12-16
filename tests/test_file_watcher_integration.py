"""End-to-end Watchdog integration tests for monitoring.file_watcher on Windows."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, List

from monitoring import EventProcessor, EventType, FileEvent, FileWatcher


def _wait_until(predicate: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


def test_watchdog_multi_directory_and_lifecycle_events(tmp_path: Path) -> None:
    dir1 = tmp_path / "configs"
    dir2 = tmp_path / "scripts"
    single_parent = tmp_path / "single"
    for d in (dir1, dir2, single_parent):
        d.mkdir()

    single_file = single_parent / "critical.env"
    sibling_file = single_parent / "ignored.txt"
    single_file.write_text("KEY=1", encoding="utf-8")
    sibling_file.write_text("ignore", encoding="utf-8")

    events: List[FileEvent] = []
    processor = EventProcessor(debounce_seconds=0.1, async_dispatch=True)
    watcher = FileWatcher(
        event_processor=processor,
        allowed_roots=[tmp_path],
        health_check_interval=0.3,
    )
    watcher.subscribe(events.append)
    watcher.add_directory(dir1, recursive=True)
    watcher.add_directory(dir2, recursive=True)
    watcher.add_file(single_file)

    assert watcher.start() is True
    assert _wait_until(
        lambda: any(e.event_type == EventType.SERVICE_STARTED for e in events)
    )
    status = watcher.get_status()
    assert status.running is True
    assert status.active_watches == 3
    assert status.monitored_targets == 3

    # Give Watchdog OS thread a brief moment to settle
    time.sleep(0.2)

    # 1. Create file in dir1
    created_path = dir1 / "app.json"
    created_path.write_text('{"mode":"strict"}', encoding="utf-8")
    assert _wait_until(
        lambda: any(
            e.event_type == EventType.CREATED and e.file_name == "app.json"
            for e in events
        )
    )

    # 2. Modify individual monitored file (and touch sibling which must be ignored)
    time.sleep(0.15)
    sibling_file.write_text("still ignored", encoding="utf-8")
    single_file.write_text("KEY=CHANGED_VALUE", encoding="utf-8")
    assert _wait_until(
        lambda: any(
            e.event_type == EventType.MODIFIED
            and e.file_path == str(single_file.resolve())
            and e.file_size == len("KEY=CHANGED_VALUE")
            for e in events
        )
    )
    assert not any(e.file_path == str(sibling_file.resolve()) for e in events)

    # 3. Rename file inside dir1
    time.sleep(0.15)
    renamed_path = dir1 / "app_renamed.json"
    created_path.rename(renamed_path)
    assert _wait_until(
        lambda: any(
            e.event_type == EventType.RENAMED
            and e.old_path == str(created_path.resolve())
            and e.file_path == str(renamed_path.resolve())
            for e in events
        )
    )

    # 4. Move file from dir1 to dir2
    time.sleep(0.15)
    moved_path = dir2 / "app_renamed.json"
    renamed_path.replace(moved_path)
    assert _wait_until(
        lambda: any(
            e.event_type == EventType.MOVED
            and e.old_path == str(renamed_path.resolve())
            and e.file_path == str(moved_path.resolve())
            for e in events
        )
    )

    # 5. Delete file in dir2
    time.sleep(0.15)
    moved_path.unlink()
    assert _wait_until(
        lambda: any(
            e.event_type == EventType.DELETED
            and e.file_path == str(moved_path.resolve())
            for e in events
        )
    )

    watcher.stop()
    assert watcher.get_status().running is False
    assert any(e.event_type == EventType.SERVICE_STOPPED for e in events)


def test_dynamic_directory_reload_and_interruption_detection(tmp_path: Path) -> None:
    dir1 = tmp_path / "first"
    dir2 = tmp_path / "second"
    dir1.mkdir()
    dir2.mkdir()

    events: List[FileEvent] = []
    watcher = FileWatcher(
        allowed_roots=[tmp_path],
        health_check_interval=0.2,
        auto_recover=False,
    )
    watcher.subscribe(events.append)
    watcher.add_directory(dir1)

    with watcher:
        # Dynamically add second directory while running
        watcher.add_directory(dir2)
        assert watcher.get_status().active_watches == 2
        time.sleep(0.2)

        f2 = dir2 / "dynamic.txt"
        f2.write_text("live reload works", encoding="utf-8")
        assert _wait_until(
            lambda: any(
                e.event_type == EventType.CREATED and e.file_name == "dynamic.txt"
                for e in events
            )
        )

        # Simulate unexpected Watchdog observer interruption
        assert watcher._observer is not None
        watcher._observer.stop()
        watcher._observer.join(timeout=2.0)

        assert _wait_until(
            lambda: any(e.event_type == EventType.SERVICE_INTERRUPTED for e in events),
            timeout=3.0,
        )
