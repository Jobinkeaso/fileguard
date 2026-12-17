"""Trusted baseline generation, administrator-only approval, and baseline history."""

from __future__ import annotations

import logging
import os
import threading
import uuid
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Protocol, Tuple, runtime_checkable

from monitoring.directory_monitor import DirectoryMonitor, validate_target_path

from integrity.hash_engine import HashEngine, HashResult, utc_now_iso

logger = logging.getLogger(__name__)


class AuthorizationError(PermissionError):
    """Raised when a non-administrator attempts to create or approve a baseline."""


class BaselineAlreadyExistsError(ValueError):
    """Raised when attempting to silently overwrite an existing baseline."""


@dataclass(frozen=True)
class ActorContext:
    """Authenticated user context enforcing RBAC for baseline approval."""

    username: str
    role: str  # Expected 'admin' for baseline creation/approval

    @property
    def is_admin(self) -> bool:
        return self.role.strip().lower() == "admin"


@dataclass(frozen=True)
class BaselineRecord:
    """Immutable snapshot of a versioned trusted SHA-256 baseline record."""

    baseline_id: str
    file_path: str
    file_name: str
    sha256_hash: str
    file_size: int
    version: int
    is_current: bool
    approved_by: str
    approved_role: str
    approved_at: str
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "baseline_id": self.baseline_id,
            "file_path": self.file_path,
            "file_name": self.file_name,
            "sha256_hash": self.sha256_hash,
            "file_size": self.file_size,
            "version": self.version,
            "is_current": self.is_current,
            "approved_by": self.approved_by,
            "approved_role": self.approved_role,
            "approved_at": self.approved_at,
            "notes": self.notes,
        }


@runtime_checkable
class BaselineDatabaseInterface(Protocol):
    """
    Database storage contract expected from Member 3.

    Member 3 can implement this protocol directly or adapt existing DB functions
    via `CallbackBaselineStore`.
    """

    def save_baseline(self, record: BaselineRecord) -> BaselineRecord:
        """Persist a new baseline version and mark older versions for file_path non-current."""

    def get_current_baseline(self, file_path: str) -> Optional[BaselineRecord]:
        """Return the active (is_current=True) baseline record for file_path, or None."""

    def get_baseline_history(self, file_path: str) -> List[BaselineRecord]:
        """Return all baseline versions for file_path ordered oldest-to-newest."""

    def list_current_baselines(self) -> List[BaselineRecord]:
        """Return all currently active baseline records across all monitored files."""


class InMemoryBaselineStore:
    """
    Thread-safe in-memory implementation of BaselineDatabaseInterface.

    Useful for standalone Module 2 execution, demonstrations, and unit tests.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._history: Dict[str, List[BaselineRecord]] = {}

    def save_baseline(self, record: BaselineRecord) -> BaselineRecord:
        with self._lock:
            existing = self._history.get(record.file_path, [])
            archived = [replace(item, is_current=False) for item in existing]
            next_version = (archived[-1].version + 1) if archived else record.version
            stored = replace(record, version=next_version, is_current=True)
            archived.append(stored)
            self._history[record.file_path] = archived
            return stored

    def get_current_baseline(self, file_path: str) -> Optional[BaselineRecord]:
        with self._lock:
            records = self._history.get(file_path, [])
            for rec in reversed(records):
                if rec.is_current:
                    return rec
            return None

    def get_baseline_history(self, file_path: str) -> List[BaselineRecord]:
        with self._lock:
            return list(self._history.get(file_path, []))

    def list_current_baselines(self) -> List[BaselineRecord]:
        with self._lock:
            current: List[BaselineRecord] = []
            for records in self._history.values():
                for rec in reversed(records):
                    if rec.is_current:
                        current.append(rec)
                        break
            return current


class CallbackBaselineStore:
    """
    Adapter bridging Member 3's standalone database functions to BaselineDatabaseInterface.
    """

    def __init__(
        self,
        save_baseline_fn: Callable[[BaselineRecord], Any],
        get_current_baseline_fn: Callable[[str], Optional[Any]],
        get_baseline_history_fn: Callable[[str], List[Any]],
        list_current_baselines_fn: Callable[[], List[Any]],
    ) -> None:
        self._save_fn = save_baseline_fn
        self._get_current_fn = get_current_baseline_fn
        self._get_history_fn = get_baseline_history_fn
        self._list_current_fn = list_current_baselines_fn

    @staticmethod
    def _coerce(item: Any) -> BaselineRecord:
        if isinstance(item, BaselineRecord):
            return item
        if isinstance(item, dict):
            return BaselineRecord(
                baseline_id=str(item.get("baseline_id", "")),
                file_path=str(item["file_path"]),
                file_name=str(item.get("file_name") or Path(item["file_path"]).name),
                sha256_hash=str(item["sha256_hash"]),
                file_size=int(item.get("file_size", 0)),
                version=int(item.get("version", 1)),
                is_current=bool(item.get("is_current", True)),
                approved_by=str(item.get("approved_by", "system")),
                approved_role=str(item.get("approved_role", "admin")),
                approved_at=str(item.get("approved_at", "")),
                notes=str(item.get("notes", "")),
            )
        raise TypeError(f"Unsupported baseline record object: {type(item)!r}")

    def save_baseline(self, record: BaselineRecord) -> BaselineRecord:
        saved = self._save_fn(record)
        return self._coerce(saved) if saved is not None else record

    def get_current_baseline(self, file_path: str) -> Optional[BaselineRecord]:
        row = self._get_current_fn(file_path)
        return self._coerce(row) if row is not None else None

    def get_baseline_history(self, file_path: str) -> List[BaselineRecord]:
        return [self._coerce(r) for r in self._get_history_fn(file_path)]

    def list_current_baselines(self) -> List[BaselineRecord]:
        return [self._coerce(r) for r in self._list_current_fn()]


def _require_admin(actor: ActorContext, action: str) -> None:
    if not isinstance(actor, ActorContext):
        raise AuthorizationError("Valid ActorContext is required for baseline operations.")
    if not actor.username.strip():
        raise AuthorizationError("Actor username must not be empty.")
    if not actor.is_admin:
        raise AuthorizationError(
            f"User '{actor.username}' with role '{actor.role}' is not authorized to {action}. "
            "Administrator privileges are required."
        )


def _canonical_path_str(raw_path: str | Path, allowed_roots: Optional[Iterable[Path]]) -> str:
    resolved = validate_target_path(raw_path, allowed_roots=allowed_roots, must_exist=False)
    return str(resolved)


class BaselineManager:
    """
    Manages initial trusted SHA-256 baseline generation, strict administrator-only
    baseline change approvals, and historical baseline versioning.
    """

    def __init__(
        self,
        store: Optional[BaselineDatabaseInterface] = None,
        hash_engine: Optional[HashEngine] = None,
    ) -> None:
        self.store: BaselineDatabaseInterface = store or InMemoryBaselineStore()
        self.hash_engine = hash_engine or HashEngine()
        self._lock = threading.RLock()

    def create_baseline(
        self,
        file_path: str | Path,
        actor: ActorContext,
        notes: str = "Initial trusted baseline",
    ) -> BaselineRecord:
        """
        Compute SHA-256 hash and create an initial trusted baseline for a file.

        Security rule: Raises BaselineAlreadyExistsError if a baseline already exists so
        changed files can never be silently approved; use `approve_baseline_change` instead.
        """
        _require_admin(actor, "create an initial baseline")
        hash_res: HashResult = self.hash_engine.compute_file_hash(file_path)

        with self._lock:
            existing = self.store.get_current_baseline(hash_res.file_path)
            if existing is not None:
                raise BaselineAlreadyExistsError(
                    f"Baseline already exists for '{hash_res.file_path}' (version {existing.version}). "
                    "Use approve_baseline_change() after administrator review."
                )

            record = BaselineRecord(
                baseline_id=str(uuid.uuid4()),
                file_path=hash_res.file_path,
                file_name=hash_res.file_name,
                sha256_hash=hash_res.sha256_hash,
                file_size=hash_res.file_size,
                version=1,
                is_current=True,
                approved_by=actor.username,
                approved_role=actor.role,
                approved_at=utc_now_iso(),
                notes=notes.strip(),
            )
            saved = self.store.save_baseline(record)
            logger.info(
                "Initial baseline v%d created for '%s' by '%s'.",
                saved.version,
                saved.file_path,
                actor.username,
            )
            return saved

    def approve_baseline_change(
        self,
        file_path: str | Path,
        actor: ActorContext,
        notes: str = "Authorized baseline update",
    ) -> BaselineRecord:
        """
        Explicitly approve the current on-disk file state as a new baseline version.

        Restricted exclusively to administrators (`actor.is_admin`). Preserves all prior
        versions in baseline history.
        """
        _require_admin(actor, "approve baseline changes")
        hash_res: HashResult = self.hash_engine.compute_file_hash(file_path)

        with self._lock:
            history = self.store.get_baseline_history(hash_res.file_path)
            next_version = (history[-1].version + 1) if history else 1
            record = BaselineRecord(
                baseline_id=str(uuid.uuid4()),
                file_path=hash_res.file_path,
                file_name=hash_res.file_name,
                sha256_hash=hash_res.sha256_hash,
                file_size=hash_res.file_size,
                version=next_version,
                is_current=True,
                approved_by=actor.username,
                approved_role=actor.role,
                approved_at=utc_now_iso(),
                notes=notes.strip(),
            )
            saved = self.store.save_baseline(record)
            logger.info(
                "Baseline v%d approved for '%s' by admin '%s' (SHA-256: %s...).",
                saved.version,
                saved.file_path,
                actor.username,
                saved.sha256_hash[:16],
            )
            return saved

    def initialize_baselines(
        self,
        target_paths: Iterable[str | Path],
        actor: ActorContext,
        recursive: bool = True,
        notes: str = "Initial baseline scan",
    ) -> Tuple[List[BaselineRecord], List[Tuple[str, Exception]]]:
        """
        Generate initial baselines for a collection of monitored files and directories.

        Already-baselined files are skipped (never silently overwritten) so modified files
        cannot bypass integrity verification.
        """
        _require_admin(actor, "initialize trusted baselines")
        files_to_baseline: List[Path] = []
        errors: List[Tuple[str, Exception]] = []

        for raw in target_paths:
            try:
                resolved = validate_target_path(
                    raw,
                    allowed_roots=self.hash_engine.allowed_roots,
                    must_exist=True,
                )
            except Exception as exc:
                errors.append((str(raw), exc))
                continue

            if resolved.is_file():
                files_to_baseline.append(resolved)
            elif resolved.is_dir():
                if recursive:
                    for root_dir, _, filenames in os.walk(resolved):
                        for name in filenames:
                            files_to_baseline.append(Path(root_dir) / name)
                else:
                    files_to_baseline.extend(p for p in resolved.iterdir() if p.is_file())

        created: List[BaselineRecord] = []
        for fpath in files_to_baseline:
            try:
                canonical = str(fpath.resolve())
                if self.store.get_current_baseline(canonical) is not None:
                    continue
                created.append(self.create_baseline(canonical, actor=actor, notes=notes))
            except Exception as exc:
                errors.append((str(fpath), exc))

        return created, errors

    def initialize_from_directory_monitor(
        self,
        directory_monitor: DirectoryMonitor,
        actor: ActorContext,
        notes: str = "Initial baseline from DirectoryMonitor",
    ) -> Tuple[List[BaselineRecord], List[Tuple[str, Exception]]]:
        """Build initial baselines for all enabled targets registered in Member 1's DirectoryMonitor."""
        _require_admin(actor, "initialize baselines from DirectoryMonitor")
        created: List[BaselineRecord] = []
        errors: List[Tuple[str, Exception]] = []

        for target in directory_monitor.list_targets(enabled_only=True):
            recs, errs = self.initialize_baselines(
                [target.path],
                actor=actor,
                recursive=target.recursive,
                notes=notes,
            )
            created.extend(recs)
            errors.extend(errs)

        return created, errors

    def get_current_baseline(self, file_path: str | Path) -> Optional[BaselineRecord]:
        """Return active baseline for a file path if present."""
        canonical = _canonical_path_str(file_path, self.hash_engine.allowed_roots)
        return self.store.get_current_baseline(canonical)

    def get_baseline_history(self, file_path: str | Path) -> List[BaselineRecord]:
        """Return full versioned baseline history for a file path."""
        canonical = _canonical_path_str(file_path, self.hash_engine.allowed_roots)
        return self.store.get_baseline_history(canonical)

    def list_current_baselines(self) -> List[BaselineRecord]:
        """List all active trusted baselines."""
        return self.store.list_current_baselines()
