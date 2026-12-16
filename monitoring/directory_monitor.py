"""Authorized target registry, path validation, and multi-directory scope management."""

from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


class PathValidationError(ValueError):
    """Raised when a supplied path fails security, traversal, or existence validation."""


@dataclass(frozen=True)
class MonitoredTarget:
    """Represents a validated authorized file or directory target."""

    path: str
    target_type: str  # "directory" or "file"
    recursive: bool
    enabled: bool
    added_at: str


@dataclass(frozen=True)
class WatchSpec:
    """Watchdog observer schedule specification derived from registered targets."""

    watch_path: str
    recursive: bool


def _is_within(path: Path, root: Path) -> bool:
    """Return True if `path` equals or is nested inside `root` (case-aware per OS)."""
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def validate_target_path(
    raw_path: str | Path,
    allowed_roots: Optional[Iterable[str | Path]] = None,
    must_exist: bool = True,
    expected_type: Optional[str] = None,
) -> Path:
    """
    Validate and canonicalize a file or directory path for monitoring.

    Security & Windows 11 checks:
    - Rejects empty inputs, null bytes, and explicit '..' traversal segments.
    - Rejects Windows reserved device names (CON, NUL, COM1, etc.).
    - Resolves symlinks and relative segments to an absolute canonical Path.
    - Enforces containment within `allowed_roots` if provided.
    - Verifies existence and readability without modifying any filesystem state.
    """
    if raw_path is None:
        raise PathValidationError("Path cannot be None.")

    raw_str = str(raw_path).strip()
    if not raw_str:
        raise PathValidationError("Path must be a non-empty string.")

    if "\x00" in raw_str:
        raise PathValidationError("Null bytes are not permitted in paths.")

    normalized_slashes = raw_str.replace("\\", "/")
    segments = [seg for seg in normalized_slashes.split("/") if seg]
    if ".." in segments:
        raise PathValidationError("Directory traversal ('..') is not allowed.")

    for seg in segments:
        stem = seg.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise PathValidationError(
                f"Windows reserved device name '{seg}' is not a valid monitoring target."
            )

    try:
        resolved = Path(raw_str).resolve(strict=False)
    except OSError as exc:
        raise PathValidationError(f"Failed to resolve path '{raw_str}': {exc}") from exc

    if allowed_roots is not None:
        resolved_roots = [Path(r).resolve(strict=False) for r in allowed_roots]
        if not resolved_roots:
            raise PathValidationError("No authorized root directories are configured.")
        if not any(_is_within(resolved, root) for root in resolved_roots):
            roots_display = ", ".join(str(r) for r in resolved_roots)
            raise PathValidationError(
                f"Path '{resolved}' is outside authorized roots ({roots_display})."
            )

    if must_exist:
        if not resolved.exists():
            raise PathValidationError(f"Target path does not exist: '{resolved}'.")
        if expected_type == "directory" and not resolved.is_dir():
            raise PathValidationError(
                f"Expected a directory, but found a file: '{resolved}'."
            )
        if expected_type == "file" and not resolved.is_file():
            raise PathValidationError(
                f"Expected a regular file, but found a directory: '{resolved}'."
            )
        if not os.access(resolved, os.R_OK):
            raise PathValidationError(f"Target path is not readable: '{resolved}'.")

    return resolved


class DirectoryMonitor:
    """
    Thread-safe registry of authorized files and directories to watch simultaneously.

    Computes Watchdog watch specifications and enforces exact monitoring scope so
    parent fallback watches for individual files never leak events from sibling files.
    """

    def __init__(self, allowed_roots: Optional[Iterable[str | Path]] = None) -> None:
        self._lock = threading.RLock()
        self._allowed_roots: Optional[List[Path]] = (
            [Path(r).resolve(strict=False) for r in allowed_roots]
            if allowed_roots is not None
            else None
        )
        self._targets: Dict[str, MonitoredTarget] = {}

    @property
    def allowed_roots(self) -> Optional[List[Path]]:
        """Return configured authorized root directories, if restricted."""
        with self._lock:
            return list(self._allowed_roots) if self._allowed_roots is not None else None

    def set_allowed_roots(self, roots: Optional[Iterable[str | Path]]) -> None:
        """Update authorized root directories."""
        with self._lock:
            self._allowed_roots = (
                [Path(r).resolve(strict=False) for r in roots]
                if roots is not None
                else None
            )

    def add_directory(
        self, dir_path: str | Path, recursive: bool = True
    ) -> MonitoredTarget:
        """Validate and register an authorized directory for monitoring."""
        with self._lock:
            resolved = validate_target_path(
                dir_path,
                allowed_roots=self._allowed_roots,
                must_exist=True,
                expected_type="directory",
            )
            key = str(resolved)
            target = MonitoredTarget(
                path=key,
                target_type="directory",
                recursive=bool(recursive),
                enabled=True,
                added_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
            self._targets[key] = target
            logger.info(
                "Registered monitored directory '%s' (recursive=%s).",
                key,
                target.recursive,
            )
            return target

    def add_file(self, file_path: str | Path) -> MonitoredTarget:
        """Validate and register an individual authorized file for monitoring."""
        with self._lock:
            resolved = validate_target_path(
                file_path,
                allowed_roots=self._allowed_roots,
                must_exist=True,
                expected_type="file",
            )
            key = str(resolved)
            target = MonitoredTarget(
                path=key,
                target_type="file",
                recursive=False,
                enabled=True,
                added_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
            self._targets[key] = target
            logger.info("Registered monitored file '%s'.", key)
            return target

    def add_target(
        self, target_path: str | Path, recursive: bool = True
    ) -> MonitoredTarget:
        """Auto-detect file vs directory after validation and register it."""
        with self._lock:
            resolved = validate_target_path(
                target_path,
                allowed_roots=self._allowed_roots,
                must_exist=True,
            )
            if resolved.is_dir():
                return self.add_directory(resolved, recursive=recursive)
            return self.add_file(resolved)

    def remove_target(self, target_path: str | Path) -> bool:
        """Remove a registered file or directory from monitoring."""
        resolved_str = str(Path(target_path).resolve(strict=False))
        with self._lock:
            removed = self._targets.pop(resolved_str, None) is not None
            if removed:
                logger.info("Removed monitored target '%s'.", resolved_str)
            return removed

    def set_target_enabled(self, target_path: str | Path, enabled: bool) -> bool:
        """Enable or disable monitoring for a registered target."""
        resolved_str = str(Path(target_path).resolve(strict=False))
        with self._lock:
            existing = self._targets.get(resolved_str)
            if existing is None:
                return False
            self._targets[resolved_str] = MonitoredTarget(
                path=existing.path,
                target_type=existing.target_type,
                recursive=existing.recursive,
                enabled=bool(enabled),
                added_at=existing.added_at,
            )
            return True

    def list_targets(self, enabled_only: bool = False) -> List[MonitoredTarget]:
        """Return all registered targets."""
        with self._lock:
            targets = list(self._targets.values())
        if enabled_only:
            return [t for t in targets if t.enabled]
        return targets

    def is_path_monitored(self, raw_path: str | Path) -> bool:
        """
        Determine whether a filesystem path falls under any active monitored target.

        Enforces:
        - Exact match for individually monitored files.
        - Recursive subtree match for recursive monitored directories.
        - Direct-child match only for non-recursive monitored directories.
        """
        try:
            candidate = Path(raw_path).resolve(strict=False)
        except OSError:
            return False

        with self._lock:
            if self._allowed_roots is not None and not any(
                _is_within(candidate, root) for root in self._allowed_roots
            ):
                return False

            for target in self._targets.values():
                if not target.enabled:
                    continue
                target_path = Path(target.path)
                if target.target_type == "file":
                    if candidate == target_path:
                        return True
                else:
                    if target.recursive:
                        if _is_within(candidate, target_path) and candidate != target_path:
                            return True
                    else:
                        if candidate.parent == target_path:
                            return True
        return False

    def get_watch_specs(self) -> Tuple[List[WatchSpec], List[str]]:
        """
        Build deduplicated Watchdog watch specifications for all active targets.

        Returns (watch_specs, inaccessible_targets).
        """
        with self._lock:
            active_targets = [t for t in self._targets.values() if t.enabled]

        dir_specs: Dict[str, bool] = {}
        inaccessible: List[str] = []

        for target in active_targets:
            path_obj = Path(target.path)
            if target.target_type == "directory":
                if not path_obj.exists() or not path_obj.is_dir():
                    inaccessible.append(target.path)
                    continue
                prev = dir_specs.get(target.path, False)
                dir_specs[target.path] = prev or target.recursive
            else:
                parent = path_obj.parent
                if not parent.exists() or not parent.is_dir():
                    inaccessible.append(target.path)
                    continue
                parent_str = str(parent)
                if parent_str not in dir_specs:
                    dir_specs[parent_str] = False

        specs = [
            WatchSpec(watch_path=path_str, recursive=rec)
            for path_str, rec in sorted(dir_specs.items())
        ]
        return specs, inaccessible

    def check_target_health(self) -> List[str]:
        """Verify all active targets still exist and remain readable."""
        with self._lock:
            active_targets = [t for t in self._targets.values() if t.enabled]

        failures: List[str] = []
        for target in active_targets:
            p = Path(target.path)
            if not p.exists():
                failures.append(f"Monitored target missing: '{target.path}'")
            elif not os.access(p, os.R_OK):
                failures.append(f"Monitored target unreadable: '{target.path}'")
        return failures
