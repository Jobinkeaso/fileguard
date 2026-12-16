"""Main Watchdog file system monitoring orchestrator for FileGuard Module 1."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Set

from watchdog.observers import Observer

from monitoring.directory_monitor import DirectoryMonitor, MonitoredTarget
from monitoring.event_handler import FileGuardEventHandler
from monitoring.event_processor import EventCallback, EventProcessor, EventType, FileEvent

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class WatcherStatus:
    """Snapshot of the FileWatcher engine's operational state."""

    running: bool
    started_at: Optional[str]
    active_watches: int
    monitored_targets: int
    events_processed: int
    errors_count: int
    last_error: Optional[str]


class FileWatcher:
    """
    Coordinates multi-directory and multi-file Watchdog monitoring, lifecycle control,
    interruption detection, and real-time standardized event notifications.
    """

    def __init__(
        self,
        directory_monitor: Optional[DirectoryMonitor] = None,
        event_processor: Optional[EventProcessor] = None,
        allowed_roots: Optional[Iterable[str | Path]] = None,
        health_check_interval: float = 2.0,
        auto_recover: bool = True,
    ) -> None:
        self.directory_monitor = directory_monitor or DirectoryMonitor(
            allowed_roots=allowed_roots
        )
        self.event_processor = event_processor or EventProcessor()
        self.health_check_interval = max(0.2, float(health_check_interval))
        self.auto_recover = bool(auto_recover)

        self._lock = threading.RLock()
        self._observer: Optional[Observer] = None
        self._handler = FileGuardEventHandler(
            directory_monitor=self.directory_monitor,
            event_processor=self.event_processor,
        )
        self._running = False
        self._started_at: Optional[str] = None
        self._active_watches = 0
        self._last_error: Optional[str] = None

        self._stop_event = threading.Event()
        self._health_thread: Optional[threading.Thread] = None
        self._reported_health_issues: Set[str] = set()

    def __enter__(self) -> "FileWatcher":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    def subscribe(self, callback: EventCallback) -> None:
        """Subscribe another module's callback to receive real-time FileEvent objects."""
        self.event_processor.subscribe(callback)

    def unsubscribe(self, callback: EventCallback) -> None:
        """Unsubscribe a previously registered event callback."""
        self.event_processor.unsubscribe(callback)

    def add_directory(self, dir_path: str | Path, recursive: bool = True) -> MonitoredTarget:
        """Validate and add a directory to monitor; reloads watches if running."""
        target = self.directory_monitor.add_directory(dir_path, recursive=recursive)
        if self._running:
            self.reload()
        return target

    def add_file(self, file_path: str | Path) -> MonitoredTarget:
        """Validate and add an individual file to monitor; reloads watches if running."""
        target = self.directory_monitor.add_file(file_path)
        if self._running:
            self.reload()
        return target

    def remove_target(self, target_path: str | Path) -> bool:
        """Remove a monitored file or directory; reloads watches if running."""
        removed = self.directory_monitor.remove_target(target_path)
        if removed and self._running:
            self.reload()
        return removed

    def _schedule_all(self, observer: Observer) -> int:
        """Schedule Watchdog watches for all enabled targets."""
        specs, inaccessible = self.directory_monitor.get_watch_specs()
        for missing_path in inaccessible:
            msg = f"Monitored target is inaccessible or missing: '{missing_path}'"
            self._last_error = msg
            self.event_processor.emit_access_error(missing_path, msg)

        scheduled = 0
        for spec in specs:
            try:
                observer.schedule(
                    self._handler,
                    spec.watch_path,
                    recursive=spec.recursive,
                )
                scheduled += 1
            except OSError as exc:
                msg = f"Failed to schedule Watchdog watch on '{spec.watch_path}': {exc}"
                logger.error(msg)
                self._last_error = msg
                self.event_processor.emit_access_error(spec.watch_path, msg)
        return scheduled

    def start(self) -> bool:
        """Start real-time Watchdog monitoring and health supervision safely."""
        with self._lock:
            if self._running and self._observer is not None and self._observer.is_alive():
                return True

            self._stop_event.clear()
            self._last_error = None
            self._reported_health_issues.clear()
            self.event_processor.start()

            try:
                observer = Observer()
                scheduled = self._schedule_all(observer)
                observer.start()
                self._observer = observer
                self._active_watches = scheduled
                self._running = True
                self._started_at = datetime.now(timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                )
            except Exception as exc:
                self._running = False
                self._observer = None
                self._active_watches = 0
                self._last_error = str(exc)
                logger.exception("Failed to start FileWatcher observer: %s", exc)
                self.event_processor.emit_service_event(
                    EventType.SERVICE_INTERRUPTED,
                    target="FileWatcher",
                    details=f"Failed to start observer: {exc}",
                )
                return False

            if self._health_thread is None or not self._health_thread.is_alive():
                self._health_thread = threading.Thread(
                    target=self._health_monitor_loop,
                    daemon=True,
                    name="fileguard-watcher-health",
                )
                self._health_thread.start()

            self.event_processor.emit_service_event(
                EventType.SERVICE_STARTED,
                target="FileWatcher",
                details=f"Started monitoring with {scheduled} active watch(es).",
            )
            logger.info("FileWatcher started (%d active watch(es)).", scheduled)
            return True

    def stop(self, timeout: float = 5.0) -> None:
        """Safely stop Watchdog observer, health monitor, and event dispatcher."""
        with self._lock:
            was_running = self._running
            self._running = False
            self._stop_event.set()
            observer = self._observer
            self._observer = None
            health_thread = self._health_thread
            self._health_thread = None
            self._active_watches = 0

        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=timeout)
            except Exception as exc:
                logger.warning("Error while stopping Watchdog observer: %s", exc)

        if health_thread is not None and health_thread.is_alive():
            health_thread.join(timeout=timeout)

        if was_running:
            self.event_processor.emit_service_event(
                EventType.SERVICE_STOPPED,
                target="FileWatcher",
                details="Monitoring service stopped safely.",
            )
            logger.info("FileWatcher stopped safely.")

        self.event_processor.stop(drain=True, timeout=timeout)

    def reload(self) -> int:
        """Reload Watchdog watches dynamically after target additions or removals."""
        with self._lock:
            if not self._running or self._observer is None:
                return 0
            try:
                self._observer.unschedule_all()
                scheduled = self._schedule_all(self._observer)
                self._active_watches = scheduled
                logger.info("Reloaded FileWatcher watches (%d active).", scheduled)
                return scheduled
            except Exception as exc:
                logger.warning(
                    "unschedule_all failed (%s); recreating Watchdog observer.", exc
                )
                try:
                    self._observer.stop()
                    self._observer.join(timeout=3.0)
                except Exception:
                    pass
                observer = Observer()
                scheduled = self._schedule_all(observer)
                observer.start()
                self._observer = observer
                self._active_watches = scheduled
                return scheduled

    def _health_monitor_loop(self) -> None:
        """Detect unexpected Watchdog interruptions and inaccessible monitored targets."""
        while not self._stop_event.wait(timeout=self.health_check_interval):
            with self._lock:
                expected_running = self._running
                observer_alive = (
                    self._observer is not None and self._observer.is_alive()
                )

            if not expected_running:
                break

            if not observer_alive:
                msg = "Watchdog observer thread terminated unexpectedly."
                self._last_error = msg
                logger.error(msg)
                self.event_processor.emit_service_event(
                    EventType.SERVICE_INTERRUPTED,
                    target="FileWatcher",
                    details=msg,
                )
                if self.auto_recover:
                    with self._lock:
                        self._running = False
                    self.start()
                continue

            failures = self.directory_monitor.check_target_health()
            current_failures = set(failures)
            for issue in failures:
                if issue not in self._reported_health_issues:
                    self._last_error = issue
                    self.event_processor.emit_access_error("FileWatcher", issue)
            self._reported_health_issues = current_failures

    def get_status(self) -> WatcherStatus:
        """Return live telemetry for the monitoring engine."""
        with self._lock:
            observer_alive = (
                self._observer is not None and self._observer.is_alive()
            )
            stats = self.event_processor.get_stats()
            return WatcherStatus(
                running=self._running and observer_alive,
                started_at=self._started_at,
                active_watches=self._active_watches,
                monitored_targets=len(
                    self.directory_monitor.list_targets(enabled_only=True)
                ),
                events_processed=stats["events_processed"],
                errors_count=stats["errors_count"],
                last_error=self._last_error,
            )

    def get_recent_events(self, limit: int = 100) -> List[FileEvent]:
        """Return recent standardized FileEvent records."""
        return self.event_processor.get_recent_events(limit=limit)
