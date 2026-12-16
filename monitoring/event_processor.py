"""Standardized file event models, normalization, debouncing, and real-time dispatch."""

from __future__ import annotations

import logging
import queue
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)


class EventType:
    """Canonical event_type values emitted by the FileGuard monitoring engine."""

    CREATED = "created"
    MODIFIED = "modified"
    DELETED = "deleted"
    RENAMED = "renamed"
    MOVED = "moved"
    ACCESS_ERROR = "access_error"
    SERVICE_STARTED = "service_started"
    SERVICE_STOPPED = "service_stopped"
    SERVICE_INTERRUPTED = "service_interrupted"

    ALL = frozenset(
        {
            CREATED,
            MODIFIED,
            DELETED,
            RENAMED,
            MOVED,
            ACCESS_ERROR,
            SERVICE_STARTED,
            SERVICE_STOPPED,
            SERVICE_INTERRUPTED,
        }
    )


@dataclass(frozen=True)
class FileEvent:
    """
    Standardized FileGuard event matching the Module 1 integration contract.

    Contract fields:
        event_id, event_type, file_name, file_path, old_path, timestamp, file_size
    """

    event_id: str
    event_type: str
    file_name: str
    file_path: str
    old_path: Optional[str]
    timestamp: str
    file_size: Optional[int]
    details: Optional[str] = None

    def to_dict(self, include_details: bool = False) -> Dict[str, Any]:
        """Serialize event into the standardized dictionary format for Members 2 & 3."""
        payload: Dict[str, Any] = {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "file_name": self.file_name,
            "file_path": self.file_path,
            "old_path": self.old_path,
            "timestamp": self.timestamp,
            "file_size": self.file_size,
        }
        if include_details and self.details is not None:
            payload["details"] = self.details
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FileEvent":
        """Reconstruct a FileEvent from a serialized dictionary."""
        return cls(
            event_id=str(data["event_id"]),
            event_type=str(data["event_type"]),
            file_name=str(data["file_name"]),
            file_path=str(data["file_path"]),
            old_path=data.get("old_path"),
            timestamp=str(data["timestamp"]),
            file_size=data.get("file_size"),
            details=data.get("details"),
        )


EventCallback = Callable[[FileEvent], None]


def utc_timestamp_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def normalize_path_str(raw_path: str | Path) -> str:
    """Resolve a path to a normalized string without requiring it to exist."""
    try:
        return str(Path(raw_path).resolve(strict=False))
    except OSError:
        return str(Path(raw_path))


class EventProcessor:
    """
    Normalizes, debounces, enriches, and dispatches standardized FileEvent objects
    to registered subscribers in real time.
    """

    def __init__(
        self,
        debounce_seconds: float = 0.35,
        history_size: int = 1000,
        async_dispatch: bool = True,
        stat_retries: int = 3,
        stat_retry_delay: float = 0.05,
        move_correlation_window: Optional[float] = None,
    ) -> None:
        self.debounce_seconds = max(0.0, float(debounce_seconds))
        self.async_dispatch = bool(async_dispatch)
        self.stat_retries = max(1, int(stat_retries))
        self.stat_retry_delay = max(0.0, float(stat_retry_delay))
        if move_correlation_window is None:
            self.move_correlation_window = 0.15 if self.async_dispatch else 0.0
        else:
            self.move_correlation_window = max(0.0, float(move_correlation_window))

        self._subscribers: List[EventCallback] = []
        self._sub_lock = threading.RLock()

        self._debounce_lock = threading.Lock()
        self._recent_keys: Dict[Tuple[str, str], float] = {}

        self._pending_lock = threading.Lock()
        self._pending_deletes: Dict[str, Tuple[str, threading.Timer]] = {}
        self._pending_creates: Dict[str, Tuple[str, Optional[int], threading.Timer]] = {}

        self._history_lock = threading.Lock()
        self._history: Deque[FileEvent] = deque(maxlen=max(1, history_size))
        self._events_processed = 0
        self._errors_count = 0

        self._queue: "queue.Queue[Optional[FileEvent]]" = queue.Queue()
        self._worker_thread: Optional[threading.Thread] = None
        self._running = False

    def start(self) -> None:
        """Start background event dispatch worker if async_dispatch is enabled."""
        if not self.async_dispatch:
            self._running = True
            return
        with self._sub_lock:
            if self._running and self._worker_thread and self._worker_thread.is_alive():
                return
            self._running = True
            self._worker_thread = threading.Thread(
                target=self._dispatch_loop,
                daemon=True,
                name="fileguard-event-dispatcher",
            )
            self._worker_thread.start()
            logger.debug("EventProcessor async dispatcher started.")

    def stop(self, drain: bool = True, timeout: float = 5.0) -> None:
        """Stop the background dispatch worker safely."""
        self._flush_all_pending(publish=drain)

        with self._sub_lock:
            if not self._running:
                return
            self._running = False
            thread = self._worker_thread

        if self.async_dispatch and thread is not None:
            if drain:
                self._queue.put(None)
            else:
                # Clear queued items before sentinel
                while not self._queue.empty():
                    try:
                        self._queue.get_nowait()
                        self._queue.task_done()
                    except queue.Empty:
                        break
                self._queue.put(None)
            thread.join(timeout=timeout)
            with self._sub_lock:
                self._worker_thread = None
            logger.debug("EventProcessor async dispatcher stopped.")

    def subscribe(self, callback: EventCallback) -> None:
        """Register a callback to receive standardized FileEvent notifications."""
        if not callable(callback):
            raise TypeError("Subscriber callback must be callable.")
        with self._sub_lock:
            if callback not in self._subscribers:
                self._subscribers.append(callback)

    def unsubscribe(self, callback: EventCallback) -> None:
        """Remove a previously registered subscriber callback."""
        with self._sub_lock:
            self._subscribers = [cb for cb in self._subscribers if cb != callback]

    def _is_debounced(self, event_type: str, canonical_path: str) -> bool:
        """Suppress duplicate OS events fired within debounce_seconds for the same path."""
        if self.debounce_seconds <= 0.0:
            return False
        now = time.monotonic()
        key = (event_type, canonical_path)
        with self._debounce_lock:
            last = self._recent_keys.get(key)
            if last is not None and (now - last) < self.debounce_seconds:
                return True
            self._recent_keys[key] = now
            if len(self._recent_keys) > 2048:
                cutoff = now - max(10.0, self.debounce_seconds * 10)
                self._recent_keys = {
                    k: ts for k, ts in self._recent_keys.items() if ts >= cutoff
                }
        return False

    def _read_file_size_safely(self, target: Path) -> Tuple[Optional[int], Optional[str]]:
        """
        Read file byte size without modifying or locking the file.

        Returns (size, error_message). On transient Windows sharing violations,
        retries briefly before reporting an access error.
        """
        last_error: Optional[str] = None
        for attempt in range(self.stat_retries):
            try:
                if not target.exists():
                    return None, f"File not found: '{target}'"
                if not target.is_file():
                    return None, f"Target is not a regular file: '{target}'"
                # Verify read access safely via stat + non-destructive open probe
                size = target.stat().st_size
                with target.open("rb"):
                    pass
                return int(size), None
            except FileNotFoundError:
                return None, f"File vanished before stat: '{target}'"
            except PermissionError as exc:
                last_error = f"Permission denied accessing '{target}': {exc}"
            except OSError as exc:
                last_error = f"OS error accessing '{target}': {exc}"

            if attempt < self.stat_retries - 1 and self.stat_retry_delay > 0:
                time.sleep(self.stat_retry_delay)

        return None, last_error

    def _build_event(
        self,
        event_type: str,
        file_path: str,
        old_path: Optional[str] = None,
        file_size: Optional[int] = None,
        details: Optional[str] = None,
    ) -> FileEvent:
        if event_type not in EventType.ALL:
            raise ValueError(f"Unsupported event_type: {event_type}")
        path_obj = Path(file_path)
        file_name = path_obj.name or str(file_path)
        return FileEvent(
            event_id=str(uuid.uuid4()),
            event_type=event_type,
            file_name=file_name,
            file_path=file_path,
            old_path=old_path,
            timestamp=utc_timestamp_iso(),
            file_size=file_size,
            details=details,
        )

    def _publish(self, event: FileEvent) -> FileEvent:
        """Record event in history and dispatch to subscribers."""
        with self._history_lock:
            self._history.append(event)
            self._events_processed += 1
            if event.event_type in (EventType.ACCESS_ERROR, EventType.SERVICE_INTERRUPTED):
                self._errors_count += 1

        if self.async_dispatch and self._running:
            self._queue.put(event)
        else:
            self._notify_subscribers(event)
        return event

    def _dispatch_loop(self) -> None:
        while True:
            event = self._queue.get()
            try:
                if event is None:
                    break
                self._notify_subscribers(event)
            finally:
                self._queue.task_done()

    def _notify_subscribers(self, event: FileEvent) -> None:
        with self._sub_lock:
            callbacks = list(self._subscribers)
        for cb in callbacks:
            try:
                cb(event)
            except Exception as exc:
                logger.exception(
                    "Subscriber %r raised an error handling event %s: %s",
                    cb,
                    event.event_id,
                    exc,
                )

    def _flush_pending_delete(self, corr_key: str, expected_path: str) -> None:
        with self._pending_lock:
            entry = self._pending_deletes.get(corr_key)
            if entry is None or entry[0] != expected_path:
                return
            del self._pending_deletes[corr_key]

        event = self._build_event(
            event_type=EventType.DELETED,
            file_path=expected_path,
            old_path=None,
            file_size=None,
        )
        self._publish(event)

    def _flush_pending_create(
        self, corr_key: str, expected_path: str, file_size: Optional[int]
    ) -> None:
        with self._pending_lock:
            entry = self._pending_creates.get(corr_key)
            if entry is None or entry[0] != expected_path:
                return
            del self._pending_creates[corr_key]

        event = self._build_event(
            event_type=EventType.CREATED,
            file_path=expected_path,
            old_path=None,
            file_size=file_size,
        )
        self._publish(event)

    def _flush_all_pending(self, publish: bool = True) -> None:
        with self._pending_lock:
            deletes = list(self._pending_deletes.values())
            creates = list(self._pending_creates.values())
            self._pending_deletes.clear()
            self._pending_creates.clear()

        for path_str, timer in deletes:
            timer.cancel()
            if publish:
                self._publish(
                    self._build_event(
                        event_type=EventType.DELETED,
                        file_path=path_str,
                        old_path=None,
                        file_size=None,
                    )
                )

        for path_str, size, timer in creates:
            timer.cancel()
            if publish:
                self._publish(
                    self._build_event(
                        event_type=EventType.CREATED,
                        file_path=path_str,
                        old_path=None,
                        file_size=size,
                    )
                )

    def process_created(self, raw_path: str) -> Optional[FileEvent]:
        """Handle a file creation event (correlates cross-watch moves when enabled)."""
        canonical = normalize_path_str(raw_path)
        if self._is_debounced(EventType.CREATED, canonical):
            return None

        target = Path(canonical)
        size, err = self._read_file_size_safely(target)
        if err is not None:
            # If a temp file vanished immediately, skip noise; if permission denied, report error
            if "Permission denied" in err or "OS error" in err:
                return self.emit_access_error(canonical, err)
            logger.debug("Skipping transient created file '%s': %s", canonical, err)
            return None

        if self.move_correlation_window > 0.0 and self.async_dispatch and self._running:
            corr_key = target.name.lower()
            with self._pending_lock:
                pending_del = self._pending_deletes.get(corr_key)
                if pending_del is not None:
                    del_path, del_timer = pending_del
                    if str(Path(del_path).parent).lower() != str(target.parent).lower():
                        del self._pending_deletes[corr_key]
                        del_timer.cancel()
                        return self.process_moved(del_path, canonical)

                existing_create = self._pending_creates.pop(corr_key, None)
                if existing_create is not None:
                    existing_create[2].cancel()
                    self._publish(
                        self._build_event(
                            event_type=EventType.CREATED,
                            file_path=existing_create[0],
                            old_path=None,
                            file_size=existing_create[1],
                        )
                    )
                timer = threading.Timer(
                    self.move_correlation_window,
                    self._flush_pending_create,
                    args=(corr_key, canonical, size),
                )
                timer.daemon = True
                self._pending_creates[corr_key] = (canonical, size, timer)
                timer.start()
            return None

        event = self._build_event(
            event_type=EventType.CREATED,
            file_path=canonical,
            old_path=None,
            file_size=size,
        )
        return self._publish(event)

    def process_modified(self, raw_path: str) -> Optional[FileEvent]:
        """Handle a file modification event."""
        canonical = normalize_path_str(raw_path)
        if self._is_debounced(EventType.MODIFIED, canonical):
            return None

        target = Path(canonical)
        size, err = self._read_file_size_safely(target)
        if err is not None:
            if "Permission denied" in err or "OS error" in err:
                return self.emit_access_error(canonical, err)
            logger.debug("Skipping modified file that is no longer present '%s': %s", canonical, err)
            return None

        event = self._build_event(
            event_type=EventType.MODIFIED,
            file_path=canonical,
            old_path=None,
            file_size=size,
        )
        return self._publish(event)

    def process_deleted(self, raw_path: str) -> Optional[FileEvent]:
        """Handle a file deletion event (correlates cross-watch moves when enabled)."""
        canonical = normalize_path_str(raw_path)
        if self._is_debounced(EventType.DELETED, canonical):
            return None

        if self.move_correlation_window > 0.0 and self.async_dispatch and self._running:
            target = Path(canonical)
            corr_key = target.name.lower()
            with self._pending_lock:
                pending_create = self._pending_creates.get(corr_key)
                if pending_create is not None:
                    create_path, _create_size, create_timer = pending_create
                    if str(Path(create_path).parent).lower() != str(target.parent).lower():
                        del self._pending_creates[corr_key]
                        create_timer.cancel()
                        return self.process_moved(canonical, create_path)

                existing_del = self._pending_deletes.pop(corr_key, None)
                if existing_del is not None:
                    existing_del[1].cancel()
                    self._publish(
                        self._build_event(
                            event_type=EventType.DELETED,
                            file_path=existing_del[0],
                            old_path=None,
                            file_size=None,
                        )
                    )
                timer = threading.Timer(
                    self.move_correlation_window,
                    self._flush_pending_delete,
                    args=(corr_key, canonical),
                )
                timer.daemon = True
                self._pending_deletes[corr_key] = (canonical, timer)
                timer.start()
            return None

        event = self._build_event(
            event_type=EventType.DELETED,
            file_path=canonical,
            old_path=None,
            file_size=None,
        )
        return self._publish(event)

    def process_moved(self, raw_src_path: str, raw_dest_path: str) -> Optional[FileEvent]:
        """
        Handle a Watchdog move/rename event.

        Classifies same-directory name changes as 'renamed' and cross-directory
        relocations as 'moved'.
        """
        src_canonical = normalize_path_str(raw_src_path)
        dest_canonical = normalize_path_str(raw_dest_path)

        src_parent = Path(src_canonical).parent
        dest_parent = Path(dest_canonical).parent
        event_type = (
            EventType.RENAMED
            if str(src_parent).lower() == str(dest_parent).lower()
            else EventType.MOVED
        )

        if self._is_debounced(event_type, f"{src_canonical}->{dest_canonical}"):
            return None

        dest_target = Path(dest_canonical)
        size: Optional[int] = None
        if dest_target.exists():
            size, err = self._read_file_size_safely(dest_target)
            if err is not None and ("Permission denied" in err or "OS error" in err):
                self.emit_access_error(dest_canonical, err)

        event = self._build_event(
            event_type=event_type,
            file_path=dest_canonical,
            old_path=src_canonical,
            file_size=size,
        )
        return self._publish(event)

    def emit_access_error(self, raw_path: str, details: str) -> FileEvent:
        """Emit a standardized access_error event when a monitored target cannot be read."""
        canonical = normalize_path_str(raw_path)
        logger.warning("File access error for '%s': %s", canonical, details)
        event = self._build_event(
            event_type=EventType.ACCESS_ERROR,
            file_path=canonical,
            old_path=None,
            file_size=None,
            details=details,
        )
        return self._publish(event)

    def emit_service_event(
        self,
        event_type: str,
        target: str = "FileWatcher",
        details: Optional[str] = None,
    ) -> FileEvent:
        """Emit a lifecycle/interruption event (service_started, service_stopped, service_interrupted)."""
        if event_type not in (
            EventType.SERVICE_STARTED,
            EventType.SERVICE_STOPPED,
            EventType.SERVICE_INTERRUPTED,
        ):
            raise ValueError(f"Invalid service event type: {event_type}")
        event = self._build_event(
            event_type=event_type,
            file_path=target,
            old_path=None,
            file_size=None,
            details=details,
        )
        return self._publish(event)

    def get_recent_events(self, limit: int = 100) -> List[FileEvent]:
        """Return up to `limit` most recent FileEvent objects (newest last)."""
        with self._history_lock:
            items = list(self._history)
        return items[-max(1, limit) :]

    def wait_for_idle(self, timeout: float = 5.0) -> bool:
        """Block until pending move buffers and queued events have been dispatched."""
        if not self.async_dispatch:
            return True
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._pending_lock:
                pending_empty = not self._pending_deletes and not self._pending_creates
            if pending_empty and self._queue.empty():
                return True
            time.sleep(0.01)
        with self._pending_lock:
            pending_empty = not self._pending_deletes and not self._pending_creates
        return pending_empty and self._queue.empty()

    def get_stats(self) -> Dict[str, int]:
        """Return cumulative event and error counts."""
        with self._history_lock:
            return {
                "events_processed": self._events_processed,
                "errors_count": self._errors_count,
                "buffered_events": len(self._history),
            }
