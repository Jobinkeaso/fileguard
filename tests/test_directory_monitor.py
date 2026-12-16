"""Unit tests for monitoring.directory_monitor and path validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from monitoring.directory_monitor import (
    DirectoryMonitor,
    PathValidationError,
    validate_target_path,
)


def test_validate_target_path_rejects_traversal_and_unsafe_inputs(tmp_path: Path) -> None:
    allowed = [tmp_path]
    with pytest.raises(PathValidationError):
        validate_target_path("", allowed_roots=allowed)
    with pytest.raises(PathValidationError):
        validate_target_path(None, allowed_roots=allowed)  # type: ignore[arg-type]
    with pytest.raises(PathValidationError):
        validate_target_path(f"{tmp_path}\\..\\escape.txt", allowed_roots=allowed)
    with pytest.raises(PathValidationError):
        validate_target_path(f"{tmp_path}\\bad\x00file.txt", allowed_roots=allowed)
    with pytest.raises(PathValidationError):
        validate_target_path("CON", allowed_roots=allowed)
    with pytest.raises(PathValidationError):
        validate_target_path("nul.txt", allowed_roots=allowed)


def test_validate_target_path_enforces_allowed_roots(tmp_path: Path) -> None:
    root_a = tmp_path / "allowed"
    root_b = tmp_path / "forbidden"
    root_a.mkdir()
    root_b.mkdir()
    secret_file = root_b / "secret.txt"
    secret_file.write_text("do not watch", encoding="utf-8")

    with pytest.raises(PathValidationError):
        validate_target_path(secret_file, allowed_roots=[root_a])


def test_directory_monitor_multiple_dirs_and_files_scope(tmp_path: Path) -> None:
    dir_rec = tmp_path / "dir_recursive"
    sub_dir = dir_rec / "nested"
    dir_flat = tmp_path / "dir_flat"
    flat_nested = dir_flat / "ignored_sub"
    standalone_parent = tmp_path / "standalone"

    for d in (sub_dir, flat_nested, standalone_parent):
        d.mkdir(parents=True)

    tracked_file = standalone_parent / "config.json"
    sibling_file = standalone_parent / "sibling.json"
    tracked_file.write_text('{"ok": true}', encoding="utf-8")
    sibling_file.write_text('{"ignore": true}', encoding="utf-8")

    monitor = DirectoryMonitor(allowed_roots=[tmp_path])
    monitor.add_directory(dir_rec, recursive=True)
    monitor.add_directory(dir_flat, recursive=False)
    monitor.add_file(tracked_file)

    assert monitor.is_path_monitored(dir_rec / "a.txt") is True
    assert monitor.is_path_monitored(sub_dir / "deep.txt") is True
    assert monitor.is_path_monitored(dir_flat / "top.txt") is True
    assert monitor.is_path_monitored(flat_nested / "skip.txt") is False
    assert monitor.is_path_monitored(tracked_file) is True
    assert monitor.is_path_monitored(sibling_file) is False

    specs, inaccessible = monitor.get_watch_specs()
    assert inaccessible == []
    watch_map = {s.watch_path: s.recursive for s in specs}
    assert watch_map[str(dir_rec.resolve())] is True
    assert watch_map[str(dir_flat.resolve())] is False
    assert watch_map[str(standalone_parent.resolve())] is False


def test_directory_monitor_type_mismatch_and_health_check(tmp_path: Path) -> None:
    folder = tmp_path / "watched"
    folder.mkdir()
    sample = tmp_path / "sample.txt"
    sample.write_text("hello", encoding="utf-8")

    monitor = DirectoryMonitor(allowed_roots=[tmp_path])
    with pytest.raises(PathValidationError):
        monitor.add_directory(sample)
    with pytest.raises(PathValidationError):
        monitor.add_file(folder)

    monitor.add_directory(folder)
    assert monitor.check_target_health() == []

    folder.rmdir()
    failures = monitor.check_target_health()
    assert len(failures) == 1
    assert "missing" in failures[0].lower()

    assert monitor.set_target_enabled(folder, False) is True
    assert monitor.check_target_health() == []
    assert monitor.remove_target(folder) is True
    assert monitor.list_targets() == []
