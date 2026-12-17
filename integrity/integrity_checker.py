"""File integrity verification engine comparing live SHA-256 digests against baselines."""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from monitoring.directory_monitor import DirectoryMonitor, PathValidationError, validate_target_path
from monitoring.event_processor import EventType, FileEvent

from integrity.baseline_manager import BaselineManager
from integrity.hash_engine import (
    FileAccessError,
    HashEngine,
    MissingFileError,
    utc_now_iso,
)

logger = logging.getLogger(__name__)


class IntegrityStatus:
    """Standardized integrity_status values for Module 2 verification results."""

    VERIFIED = "verified"
    VIOLATION = "violation"
    MISSING = "missing"
    UNBASELINED = "unbaselined"
    ACCESS_ERROR = "access_error"

    ALL = frozenset({VERIFIED, VIOLATION, MISSING, UNBASELINED, ACCESS_ERROR})


class ChangeType:
    """Standardized change_type values for Module 2 verification results."""

    NONE = "none"
    MODIFIED = "modified"
    MISSING = "missing"
    CREATED = "created"
    RENAMED = "renamed"
    MOVED = "moved"
    ACCESS_ERROR = "access_error"

    ALL = frozenset({NONE, MODIFIED, MISSING, CREATED, RENAMED, MOVED, ACCESS_ERROR})


@dataclass(frozen=True)
class VerificationResult:
    """
    Standardized integrity verification output matching the Module 2 integration contract.

    Contract fields:
        file_path, original_hash, current_hash, integrity_status, verification_time, change_type
    """

    file_path: str
    original_hash: Optional[str]
    current_hash: Optional[str]
    integrity_status: str
    verification_time: str
    change_type: str
    details: Optional[str] = None

    def to_dict(self, include_details: bool = False) -> Dict[str, Any]:
        """Serialize verification result to the exact integration contract dict."""
        payload: Dict[str, Any] = {
            "file_path": self.file_path,
            "original_hash": self.original_hash,
            "current_hash": self.current_hash,
            "integrity_status": self.integrity_status,
            "verification_time": self.verification_time,
            "change_type": self.change_type,
        }
        if include_details and self.details is not None:
            payload["details"] = self.details
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VerificationResult":
        return cls(
            file_path=str(data["file_path"]),
            original_hash=data.get("original_hash"),
            current_hash=data.get("current_hash"),
            integrity_status=str(data["integrity_status"]),
            verification_time=str(data["verification_time"]),
            change_type=str(data["change_type"]),
            details=data.get("details"),
        )


@dataclass(frozen=True)
class VerificationSummary:
    """Aggregated summary of a full verification scan."""

    verification_time: str
    total_checked: int
    verified: int
    violations: int
    missing: int
    unbaselined: int
    access_errors: int
    results: List[VerificationResult]

    def to_dicts(self, include_details: bool = False) -> List[Dict[str, Any]]:
        return [res.to_dict(include_details=include_details) for res in self.results]


VerificationCallback = Callable[[VerificationResult], None]


class IntegrityChecker:
    """
    Verifies monitored files against trusted SHA-256 baselines, identifies missing
    and newly created unbaselined files, and processes real-time Member 1 events.
    """

    def __init__(
        self,
        baseline_manager: BaselineManager,
        hash_engine: Optional[HashEngine] = None,
        persist_result_fn: Optional[Callable[[VerificationResult], Any]] = None,
    ) -> None:
        self.baseline_manager = baseline_manager
        self.hash_engine = hash_engine or baseline_manager.hash_engine
        self._persist_result_fn = persist_result_fn
        self._subscribers: List[VerificationCallback] = []
        self._lock = threading.RLock()

    def subscribe(self, callback: VerificationCallback) -> None:
        """Subscribe a downstream handler (e.g., Member 3 Alert Engine) to VerificationResult events."""
        if not callable(callback):
            raise TypeError("Verification callback must be callable.")
        with self._lock:
            if callback not in self._subscribers:
                self._subscribers.append(callback)

    def unsubscribe(self, callback: VerificationCallback) -> None:
        """Remove a registered verification callback."""
        with self._lock:
            self._subscribers = [cb for cb in self._subscribers if cb != callback]

    def _emit_result(self, result: VerificationResult) -> VerificationResult:
        if self._persist_result_fn is not None:
            try:
                self._persist_result_fn(result)
            except Exception as exc:
                logger.exception(
                    "Member 3 persistence callback failed for '%s': %s",
                    result.file_path,
                    exc,
                )

        with self._lock:
            callbacks = list(self._subscribers)
        for cb in callbacks:
            try:
                cb(result)
            except Exception as exc:
                logger.exception(
                    "Verification subscriber %r failed for '%s': %s",
                    cb,
                    result.file_path,
                    exc,
                )
        return result

    def verify_file(
        self,
        file_path: str | Path,
        emit: bool = True,
    ) -> VerificationResult:
        """
        Recalculate SHA-256 for a single file and compare it against its trusted baseline.

        Never automatically approves or updates a changed file's baseline.
        """
        now = utc_now_iso()
        try:
            resolved = validate_target_path(
                file_path,
                allowed_roots=self.hash_engine.allowed_roots,
                must_exist=False,
            )
            canonical = str(resolved)
        except PathValidationError as exc:
            res = VerificationResult(
                file_path=str(file_path),
                original_hash=None,
                current_hash=None,
                integrity_status=IntegrityStatus.ACCESS_ERROR,
                verification_time=now,
                change_type=ChangeType.ACCESS_ERROR,
                details=str(exc),
            )
            return self._emit_result(res) if emit else res

        baseline = self.baseline_manager.get_current_baseline(canonical)
        original_hash = baseline.sha256_hash if baseline else None

        if not resolved.exists():
            res = VerificationResult(
                file_path=canonical,
                original_hash=original_hash,
                current_hash=None,
                integrity_status=IntegrityStatus.MISSING,
                verification_time=now,
                change_type=ChangeType.MISSING,
                details=(
                    "Baselined file is missing from disk."
                    if baseline
                    else "File does not exist on disk and has no baseline."
                ),
            )
            return self._emit_result(res) if emit else res

        try:
            hash_res = self.hash_engine.compute_file_hash(canonical)
        except MissingFileError as exc:
            res = VerificationResult(
                file_path=canonical,
                original_hash=original_hash,
                current_hash=None,
                integrity_status=IntegrityStatus.MISSING,
                verification_time=now,
                change_type=ChangeType.MISSING,
                details=str(exc),
            )
            return self._emit_result(res) if emit else res
        except (FileAccessError, PathValidationError) as exc:
            res = VerificationResult(
                file_path=canonical,
                original_hash=original_hash,
                current_hash=None,
                integrity_status=IntegrityStatus.ACCESS_ERROR,
                verification_time=now,
                change_type=ChangeType.ACCESS_ERROR,
                details=str(exc),
            )
            return self._emit_result(res) if emit else res

        if baseline is None:
            res = VerificationResult(
                file_path=canonical,
                original_hash=None,
                current_hash=hash_res.sha256_hash,
                integrity_status=IntegrityStatus.UNBASELINED,
                verification_time=now,
                change_type=ChangeType.CREATED,
                details="File is not present in trusted baselines; admin approval required.",
            )
            return self._emit_result(res) if emit else res

        if hash_res.sha256_hash == baseline.sha256_hash:
            res = VerificationResult(
                file_path=canonical,
                original_hash=baseline.sha256_hash,
                current_hash=hash_res.sha256_hash,
                integrity_status=IntegrityStatus.VERIFIED,
                verification_time=now,
                change_type=ChangeType.NONE,
            )
        else:
            res = VerificationResult(
                file_path=canonical,
                original_hash=baseline.sha256_hash,
                current_hash=hash_res.sha256_hash,
                integrity_status=IntegrityStatus.VIOLATION,
                verification_time=now,
                change_type=ChangeType.MODIFIED,
                details=(
                    f"SHA-256 mismatch: baseline {baseline.sha256_hash[:16]}... "
                    f"!= current {hash_res.sha256_hash[:16]}..."
                ),
            )
        return self._emit_result(res) if emit else res

    def _collect_monitored_files(
        self,
        monitored_paths: Optional[Iterable[str | Path]] = None,
        directory_monitor: Optional[DirectoryMonitor] = None,
    ) -> Tuple[List[str], List[VerificationResult]]:
        """Expand Member 1 monitored directories and files into canonical file paths."""
        discovered: Set[str] = set()
        access_errors: List[VerificationResult] = []
        now = utc_now_iso()

        def _walk_dir(dir_path: Path, recursive: bool) -> None:
            try:
                if recursive:
                    for root_dir, _, filenames in os.walk(dir_path):
                        for name in filenames:
                            discovered.add(str((Path(root_dir) / name).resolve(strict=False)))
                else:
                    for entry in dir_path.iterdir():
                        if entry.is_file():
                            discovered.add(str(entry.resolve(strict=False)))
            except (PermissionError, OSError) as exc:
                access_errors.append(
                    VerificationResult(
                        file_path=str(dir_path),
                        original_hash=None,
                        current_hash=None,
                        integrity_status=IntegrityStatus.ACCESS_ERROR,
                        verification_time=now,
                        change_type=ChangeType.ACCESS_ERROR,
                        details=f"Unable to scan directory '{dir_path}': {exc}",
                    )
                )

        if directory_monitor is not None:
            for target in directory_monitor.list_targets(enabled_only=True):
                p = Path(target.path)
                if not p.exists():
                    access_errors.append(
                        VerificationResult(
                            file_path=target.path,
                            original_hash=None,
                            current_hash=None,
                            integrity_status=IntegrityStatus.ACCESS_ERROR,
                            verification_time=now,
                            change_type=ChangeType.ACCESS_ERROR,
                            details=f"Monitored target missing: '{target.path}'.",
                        )
                    )
                    continue
                if target.target_type == "file":
                    discovered.add(str(p.resolve(strict=False)))
                else:
                    _walk_dir(p, recursive=target.recursive)

        if monitored_paths is not None:
            for raw in monitored_paths:
                try:
                    resolved = validate_target_path(
                        raw,
                        allowed_roots=self.hash_engine.allowed_roots,
                        must_exist=False,
                    )
                except PathValidationError as exc:
                    access_errors.append(
                        VerificationResult(
                            file_path=str(raw),
                            original_hash=None,
                            current_hash=None,
                            integrity_status=IntegrityStatus.ACCESS_ERROR,
                            verification_time=now,
                            change_type=ChangeType.ACCESS_ERROR,
                            details=str(exc),
                        )
                    )
                    continue

                if resolved.is_dir():
                    _walk_dir(resolved, recursive=True)
                else:
                    discovered.add(str(resolved))

        return sorted(discovered), access_errors

    def verify_all(
        self,
        monitored_paths: Optional[Iterable[str | Path]] = None,
        directory_monitor: Optional[DirectoryMonitor] = None,
        emit: bool = True,
    ) -> VerificationSummary:
        """
        Verify all baselined files and discover any unbaselined new files across
        monitored paths from Member 1.
        """
        scan_time = utc_now_iso()
        baselines = self.baseline_manager.list_current_baselines()
        baselined_paths = [b.file_path for b in baselines]

        discovered_files, scan_errors = self._collect_monitored_files(
            monitored_paths=monitored_paths,
            directory_monitor=directory_monitor,
        )

        # Union of baselined paths and live monitored paths, preserving deterministic order
        all_paths_set: Set[str] = set(baselined_paths) | set(discovered_files)
        results: List[VerificationResult] = []

        for err_res in scan_errors:
            results.append(self._emit_result(err_res) if emit else err_res)

        for path_str in sorted(all_paths_set):
            results.append(self.verify_file(path_str, emit=emit))

        verified = sum(1 for r in results if r.integrity_status == IntegrityStatus.VERIFIED)
        violations = sum(1 for r in results if r.integrity_status == IntegrityStatus.VIOLATION)
        missing = sum(1 for r in results if r.integrity_status == IntegrityStatus.MISSING)
        unbaselined = sum(
            1 for r in results if r.integrity_status == IntegrityStatus.UNBASELINED
        )
        access_errors = sum(
            1 for r in results if r.integrity_status == IntegrityStatus.ACCESS_ERROR
        )

        return VerificationSummary(
            verification_time=scan_time,
            total_checked=len(results),
            verified=verified,
            violations=violations,
            missing=missing,
            unbaselined=unbaselined,
            access_errors=access_errors,
            results=results,
        )

    def handle_monitoring_event(self, event: FileEvent) -> Optional[VerificationResult]:
        """
        Real-time integration handler for Member 1 `FileEvent` notifications.

        Can be registered directly via `file_watcher.subscribe(checker.handle_monitoring_event)`.
        """
        if event.event_type in (
            EventType.SERVICE_STARTED,
            EventType.SERVICE_STOPPED,
            EventType.SERVICE_INTERRUPTED,
        ):
            return None

        now = utc_now_iso()

        if event.event_type == EventType.ACCESS_ERROR:
            baseline = self.baseline_manager.get_current_baseline(event.file_path)
            res = VerificationResult(
                file_path=event.file_path,
                original_hash=baseline.sha256_hash if baseline else None,
                current_hash=None,
                integrity_status=IntegrityStatus.ACCESS_ERROR,
                verification_time=now,
                change_type=ChangeType.ACCESS_ERROR,
                details=event.details or "Monitoring engine reported an access error.",
            )
            return self._emit_result(res)

        if event.event_type in (EventType.RENAMED, EventType.MOVED):
            old_baseline = (
                self.baseline_manager.get_current_baseline(event.old_path)
                if event.old_path
                else None
            )
            dest_baseline = self.baseline_manager.get_current_baseline(event.file_path)
            baseline = old_baseline or dest_baseline
            original_hash = baseline.sha256_hash if baseline else None

            current_hash: Optional[str] = None
            if Path(event.file_path).exists():
                try:
                    current_hash = self.hash_engine.compute_sha256_hex(event.file_path)
                except (FileAccessError, MissingFileError, PathValidationError) as exc:
                    res = VerificationResult(
                        file_path=event.file_path,
                        original_hash=original_hash,
                        current_hash=None,
                        integrity_status=IntegrityStatus.ACCESS_ERROR,
                        verification_time=now,
                        change_type=ChangeType.ACCESS_ERROR,
                        details=str(exc),
                    )
                    return self._emit_result(res)

            change_type = (
                ChangeType.RENAMED
                if event.event_type == EventType.RENAMED
                else ChangeType.MOVED
            )
            status = (
                IntegrityStatus.VIOLATION
                if baseline is not None
                else IntegrityStatus.UNBASELINED
            )
            res = VerificationResult(
                file_path=event.file_path,
                original_hash=original_hash,
                current_hash=current_hash,
                integrity_status=status,
                verification_time=now,
                change_type=change_type,
                details=f"File {change_type} from '{event.old_path}' to '{event.file_path}'.",
            )
            return self._emit_result(res)

        # CREATED, MODIFIED, DELETED all map cleanly through verify_file
        return self.verify_file(event.file_path, emit=True)
