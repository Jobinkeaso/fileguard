"""Unit tests for monitoring.event_processor and the standardized FileEvent contract."""

from __future__ import annotations

import time
import uuid
from pathlib import Path

from monitoring.event_processor import EventProcessor, EventType, FileEvent

CONTRACT_KEYS = {
    "event_id",
    "event_type",
    "file_name",
    "file_path",
    "old_path",
    "timestamp",
    "file_size",
}


def test_file_event_contract_serialization(tmp_path: Path) -> None:
    target = tmp_path / "policy.txt"
    target.write_text("integrity", encoding="utf-8")

    processor = EventProcessor(debounce_seconds=0.0, async_dispatch=False)
    received: list[FileEvent] = []
    processor.subscribe(received.append)

    ev = processor.process_created(str(target))
    assert ev is not None
    assert len(received) == 1

    payload = ev.to_dict()
    assert set(payload.keys()) == CONTRACT_KEYS
    uuid.UUID(payload["event_id"])  # valid UUID4 string
    assert payload["event_type"] == EventType.CREATED
    assert payload["file_name"] == "policy.txt"
    assert payload["file_path"] == str(target.resolve())
    assert payload["old_path"] is None
    assert payload["timestamp"].endswith("Z")
    assert payload["file_size"] == len("integrity")

    restored = FileEvent.from_dict(payload)
    assert restored.to_dict() == payload


def test_renamed_vs_moved_classification(tmp_path: Path) -> None:
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()

    src = dir_a / "old_name.txt"
    renamed = dir_a / "new_name.txt"
    moved = dir_b / "new_name.txt"

    renamed.write_text("12345", encoding="utf-8")
    moved.write_text("123456", encoding="utf-8")

    processor = EventProcessor(debounce_seconds=0.0, async_dispatch=False)

    rename_ev = processor.process_moved(str(src), str(renamed))
    assert rename_ev is not None
    assert rename_ev.event_type == EventType.RENAMED
    assert rename_ev.old_path == str(src.resolve())
    assert rename_ev.file_path == str(renamed.resolve())
    assert rename_ev.file_name == "new_name.txt"
    assert rename_ev.file_size == 5

    move_ev = processor.process_moved(str(renamed), str(moved))
    assert move_ev is not None
    assert move_ev.event_type == EventType.MOVED
    assert move_ev.old_path == str(renamed.resolve())
    assert move_ev.file_path == str(moved.resolve())
    assert move_ev.file_size == 6


def test_debounce_and_subscriber_isolation(tmp_path: Path) -> None:
    target = tmp_path / "notes.log"
    target.write_text("v1", encoding="utf-8")

    processor = EventProcessor(debounce_seconds=0.25, async_dispatch=False)
    ok_events: list[FileEvent] = []

    def broken_subscriber(_ev: FileEvent) -> None:
        raise RuntimeError("Subscriber crash should not stop delivery")

    processor.subscribe(broken_subscriber)
    processor.subscribe(ok_events.append)

    first = processor.process_modified(str(target))
    second = processor.process_modified(str(target))
    assert first is not None
    assert second is None  # debounced duplicate
    assert len(ok_events) == 1

    time.sleep(0.28)
    target.write_text("v2-longer", encoding="utf-8")
    third = processor.process_modified(str(target))
    assert third is not None
    assert third.file_size == len("v2-longer")
    assert len(ok_events) == 2

    processor.unsubscribe(ok_events.append)
    processor.process_deleted(str(target))
    assert len(ok_events) == 2


def test_permission_error_emits_access_error_without_altering_file(
    tmp_path: Path, monkeypatch
) -> None:
    target = tmp_path / "locked.dat"
    target.write_bytes(b"secret-bytes")

    processor = EventProcessor(
        debounce_seconds=0.0,
        async_dispatch=False,
        stat_retries=2,
        stat_retry_delay=0.01,
    )
    events: list[FileEvent] = []
    processor.subscribe(events.append)

    original_open = Path.open

    def deny_open(self: Path, *args, **kwargs):
        if self == target.resolve():
            raise PermissionError("Locked by another process")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", deny_open)

    ev = processor.process_modified(str(target))
    assert ev is not None
    assert ev.event_type == EventType.ACCESS_ERROR
    assert ev.file_size is None
    assert ev.file_path == str(target.resolve())
    assert processor.get_stats()["errors_count"] == 1

    monkeypatch.undo()
    # Ensure engine never modified or deleted the monitored file
    assert target.read_bytes() == b"secret-bytes"
