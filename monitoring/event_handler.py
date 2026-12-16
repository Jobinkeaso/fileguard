"""Watchdog FileSystemEventHandler adapter for FileGuard Module 1."""

from __future__ import annotations

import logging
from watchdog.events import FileSystemEvent, FileSystemEventHandler

from monitoring.directory_monitor import DirectoryMonitor
from monitoring.event_processor import EventProcessor

logger = logging.getLogger(__name__)


class FileGuardEventHandler(FileSystemEventHandler):
    """
    Translates Watchdog OS events into normalized FileGuard EventProcessor calls
    while enforcing DirectoryMonitor scope boundaries and safe error handling.
    """

    def __init__(
        self,
        directory_monitor: DirectoryMonitor,
        event_processor: EventProcessor,
    ) -> None:
        super().__init__()
        self.directory_monitor = directory_monitor
        self.event_processor = event_processor

    def on_created(self, event: FileSystemEvent) -> None:
        """Handle file creation events within authorized monitored targets."""
        if event.is_directory:
            return
        try:
            if not self.directory_monitor.is_path_monitored(event.src_path):
                return
            self.event_processor.process_created(event.src_path)
        except Exception as exc:
            logger.exception("Error handling created event for '%s': %s", event.src_path, exc)
            self.event_processor.emit_access_error(event.src_path, str(exc))

    def on_modified(self, event: FileSystemEvent) -> None:
        """Handle file modification events within authorized monitored targets."""
        if event.is_directory:
            return
        try:
            if not self.directory_monitor.is_path_monitored(event.src_path):
                return
            self.event_processor.process_modified(event.src_path)
        except Exception as exc:
            logger.exception("Error handling modified event for '%s': %s", event.src_path, exc)
            self.event_processor.emit_access_error(event.src_path, str(exc))

    def on_deleted(self, event: FileSystemEvent) -> None:
        """Handle file deletion events within authorized monitored targets."""
        if event.is_directory:
            return
        try:
            if not self.directory_monitor.is_path_monitored(event.src_path):
                return
            self.event_processor.process_deleted(event.src_path)
        except Exception as exc:
            logger.exception("Error handling deleted event for '%s': %s", event.src_path, exc)
            self.event_processor.emit_access_error(event.src_path, str(exc))

    def on_moved(self, event: FileSystemEvent) -> None:
        """Handle file rename and move events involving monitored targets."""
        if event.is_directory:
            return
        try:
            src_monitored = self.directory_monitor.is_path_monitored(event.src_path)
            dest_monitored = self.directory_monitor.is_path_monitored(event.dest_path)
            if not (src_monitored or dest_monitored):
                return
            self.event_processor.process_moved(event.src_path, event.dest_path)
        except Exception as exc:
            logger.exception(
                "Error handling moved event '%s' -> '%s': %s",
                event.src_path,
                getattr(event, "dest_path", ""),
                exc,
            )
            self.event_processor.emit_access_error(event.src_path, str(exc))
