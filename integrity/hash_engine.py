"""SHA-256 streaming file hashing engine for FileGuard Module 2."""

from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from monitoring.directory_monitor import PathValidationError, validate_target_path

logger = logging.getLogger(__name__)

DEFAULT_CHUNK_SIZE = 65536  # 64 KiB streaming buffer for large files


class HashingError(Exception):
    """Base exception for SHA-256 hashing failures."""


class MissingFileError(HashingError):
    """Raised when a target file does not exist or is not a regular file."""


class FileAccessError(HashingError):
    """Raised when a target file cannot be read due to permissions or OS lock."""


@dataclass(frozen=True)
class HashResult:
    """Cryptographic SHA-256 digest and metadata snapshot for a single file."""

    file_path: str
    file_name: str
    sha256_hash: str
    file_size: int
    modified_time: str
    computed_at: str


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class HashEngine:
    """
    Computes SHA-256 cryptographic hashes using Python hashlib with streaming reads,
    path validation, and read-only retry safety for Windows 11.
    """

    def __init__(
        self,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        allowed_roots: Optional[Iterable[str | Path]] = None,
        retries: int = 3,
        retry_delay: float = 0.05,
    ) -> None:
        if chunk_size < 1024:
            raise ValueError("chunk_size must be at least 1024 bytes.")
        self.chunk_size = int(chunk_size)
        self.allowed_roots = (
            [Path(r).resolve(strict=False) for r in allowed_roots]
            if allowed_roots is not None
            else None
        )
        self.retries = max(1, int(retries))
        self.retry_delay = max(0.0, float(retry_delay))

    def validate_file_path(
        self,
        raw_path: str | Path,
        allowed_roots: Optional[Iterable[str | Path]] = None,
    ) -> Path:
        """
        Validate and canonicalize a file path without modifying filesystem state.

        Raises PathValidationError or MissingFileError when invalid/missing.
        """
        effective_roots = allowed_roots if allowed_roots is not None else self.allowed_roots
        try:
            return validate_target_path(
                raw_path,
                allowed_roots=effective_roots,
                must_exist=True,
                expected_type="file",
            )
        except PathValidationError as exc:
            msg = str(exc)
            if "does not exist" in msg.lower():
                raise MissingFileError(msg) from exc
            if "not readable" in msg.lower():
                raise FileAccessError(msg) from exc
            raise

    def compute_file_hash(
        self,
        file_path: str | Path,
        allowed_roots: Optional[Iterable[str | Path]] = None,
    ) -> HashResult:
        """
        Calculate SHA-256 hash and file metadata for a file using chunked binary reads.

        Never creates, modifies, executes, or deletes the target file.
        """
        effective_roots = allowed_roots if allowed_roots is not None else self.allowed_roots

        # First validate syntax, traversal, reserved names, and root containment
        resolved = validate_target_path(
            file_path,
            allowed_roots=effective_roots,
            must_exist=False,
        )

        if not resolved.exists():
            raise MissingFileError(f"Target file does not exist: '{resolved}'.")
        if not resolved.is_file():
            raise MissingFileError(f"Target path is not a regular file: '{resolved}'.")

        last_exc: Optional[Exception] = None
        for attempt in range(self.retries):
            try:
                digest = hashlib.sha256()
                with resolved.open("rb") as handle:
                    while chunk := handle.read(self.chunk_size):
                        digest.update(chunk)
                stat_res = resolved.stat()
                mtime_iso = datetime.fromtimestamp(
                    stat_res.st_mtime, tz=timezone.utc
                ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                return HashResult(
                    file_path=str(resolved),
                    file_name=resolved.name,
                    sha256_hash=digest.hexdigest(),
                    file_size=int(stat_res.st_size),
                    modified_time=mtime_iso,
                    computed_at=utc_now_iso(),
                )
            except FileNotFoundError as exc:
                raise MissingFileError(f"File disappeared during hashing: '{resolved}'.") from exc
            except (PermissionError, OSError) as exc:
                last_exc = exc
                if attempt < self.retries - 1 and self.retry_delay > 0:
                    time.sleep(self.retry_delay)

        raise FileAccessError(
            f"Unable to read file '{resolved}' for SHA-256 hashing: {last_exc}"
        ) from last_exc

    def compute_sha256_hex(
        self,
        file_path: str | Path,
        allowed_roots: Optional[Iterable[str | Path]] = None,
    ) -> str:
        """Convenience helper returning only the lowercase 64-char SHA-256 hex digest."""
        return self.compute_file_hash(file_path, allowed_roots=allowed_roots).sha256_hash

    def compute_batch_hashes(
        self,
        file_paths: Iterable[str | Path],
        allowed_roots: Optional[Iterable[str | Path]] = None,
    ) -> Tuple[List[HashResult], List[Tuple[str, Exception]]]:
        """
        Hash multiple files safely, collecting successes and per-file errors separately.

        Returns (hash_results, errors) where errors is a list of (path_str, exception).
        """
        results: List[HashResult] = []
        errors: List[Tuple[str, Exception]] = []

        for path in file_paths:
            try:
                results.append(self.compute_file_hash(path, allowed_roots=allowed_roots))
            except Exception as exc:
                logger.warning("Hashing failed for '%s': %s", path, exc)
                errors.append((str(path), exc))

        return results, errors
