"""Unit tests for monitoring.event_handler."""

from __future__ import annotations

from pathlib import Path

from watchdog.events import (
    DirCreatedEvent,
    DirModifiedEvent,
    FileCreatedEvent,
    FileDeletedEvent,
    FileModifiedEvent,
    FileMovedEvent,
)

from monitoring.directory_monitor import DirectoryMonitor
from monitoring.event_handler import FileGuardEventHandler
from monitoring.event_processor import EventProcessor, EventType, FileEvent


def test_event_handler_filters_directories_and_unmonitored_siblings(tmp_path: Path) -> None:
    watched = tmp_path / "watched.txt"
    sibling = tmp_path / "unwatched.txt"
    watched.write_text("one", encoding="utf-8")
    sibling.write_text("two", encoding="utf-8")

    monitor = DirectoryMonitor(allowed_roots=[tmp_path])
    monitor.add_file(watched)
    processor = EventProcessor(debounce_seconds=0.0, async_dispatch=False)
    events: list[FileEvent] = []
    processor.subscribe(events.append)

    handler = FileGuardEventHandler(monitor, processor)

    # Directory events are ignored
    handler.on_created(DirCreatedEvent(str(tmp_path / "subdir")))
    handler.on_modified(DirModifiedEvent(str(tmp_path)))
    assert events == []

    # Unmonitored sibling file events are ignored
    handler.on_created(FileCreatedEvent(str(sibling)))
    handler.on_modified(FileModifiedEvent(str(sibling)))
    handler.on_deleted(FileDeletedEvent(str(sibling)))
    assert events == []

    # Tracked file events are forwarded
    handler.on_modified(FileModifiedEvent(str(watched)))
    assert len(events) == 1
    assert events[0].event_type == EventType.MODIFIED
    assert events[0].file_path == str(watched.resolve())


def test_event_handler_handles_move_and_internal_exceptions_safely(
    tmp_path: Path, monkeypatch
) -> None:
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()

    src = dir_a / "report.pdf"
    dest = dir_b / "report.pdf"
    dest.write_bytes(b"%PDF-1.4")

    monitor = DirectoryMonitor(allowed_roots=[tmp_path])
    monitor.add_directory(dir_a)
    monitor.add_directory(dir_b)
    processor = EventProcessor(debounce_seconds=0.0, async_dispatch=False)
    events: list[FileEvent] = []
    processor.subscribe(events.append)

    handler = FileGuardEventHandler(monitor, processor)
    handler.on_moved(FileMovedEvent(str(src), str(dest)))
    assert len(events) == 1
    assert events[0].event_type == EventType.MOVED
    assert events[0].old_path == str(src.resolve())
    assert events[0].file_path == str(dest.resolve())

    # Simulate unexpected exception in processor -> caught and converted to access_error
    def boom(_path: str):
        raise RuntimeError("Unexpected handler fault")

    monkeypatch.setattr(processor, "process_modified", boom)
    target = dir_a / "fault.txt"
    target.write_text("x", encoding="utf-8")
    handler.on_modified(FileModifiedEvent(str(target)))
    assert events[-1].event_type == EventType.ACCESS_ERROR
