"""Unit tests for integrity.hash_engine."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from monitoring.directory_monitor import PathValidationError

from integrity.hash_engine import FileAccessError, HashEngine, MissingFileError


def test_sha256_matches_hashlib_and_handles_large_chunked_file(tmp_path: Path) -> None:
    target = tmp_path / "large_sample.bin"
    # ~2.5 MiB payload across many 4 KiB chunks
    payload = (b"FileGuard-SHA256-Chunk-Test-" * 100_000)[:2_621_440]
    target.write_bytes(payload)
    expected_hex = hashlib.sha256(payload).hexdigest()

    engine = HashEngine(chunk_size=4096, allowed_roots=[tmp_path])
    result = engine.compute_file_hash(target)

    assert result.file_path == str(target.resolve())
    assert result.file_name == "large_sample.bin"
    assert result.sha256_hash == expected_hex
    assert result.file_size == len(payload)
    assert result.computed_at.endswith("Z")
    assert result.modified_time.endswith("Z")
    # Ensure original file bytes remain completely untouched
    assert target.read_bytes() == payload


def test_hash_engine_rejects_unsafe_paths_and_missing_files(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside.txt"
    engine = HashEngine(allowed_roots=[tmp_path])

    with pytest.raises(PathValidationError):
        engine.compute_file_hash(f"{tmp_path}\\..\\escape.txt")
    with pytest.raises(PathValidationError):
        engine.compute_file_hash("CON")
    with pytest.raises(PathValidationError):
        engine.compute_file_hash(outside)
    with pytest.raises(MissingFileError):
        engine.compute_file_hash(tmp_path / "does_not_exist.txt")


def test_hash_engine_permission_error_and_batch(tmp_path: Path, monkeypatch) -> None:
    good = tmp_path / "good.txt"
    locked = tmp_path / "locked.txt"
    good.write_text("trusted content", encoding="utf-8")
    locked.write_text("locked content", encoding="utf-8")

    engine = HashEngine(allowed_roots=[tmp_path], retries=2, retry_delay=0.01)
    original_open = Path.open

    def deny_locked(self: Path, *args, **kwargs):
        if self == locked.resolve():
            raise PermissionError("Access denied")
        return original_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", deny_locked)

    with pytest.raises(FileAccessError):
        engine.compute_file_hash(locked)

    results, errors = engine.compute_batch_hashes([good, locked, tmp_path / "missing.txt"])
    assert len(results) == 1
    assert results[0].file_name == "good.txt"
    assert len(errors) == 2
