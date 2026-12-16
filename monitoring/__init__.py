"""FileGuard Module 1: Custom Watchdog File System Monitoring Engine."""

from __future__ import annotations

import logging

from monitoring.directory_monitor import (
    DirectoryMonitor,
    MonitoredTarget,
    PathValidationError,
    WatchSpec,
    validate_target_path,
)
from monitoring.event_handler import FileGuardEventHandler
from monitoring.event_processor import (
    EventCallback,
    EventProcessor,
    EventType,
    FileEvent,
)
from monitoring.file_watcher import FileWatcher, WatcherStatus

logging.getLogger(__name__).addHandler(logging.NullHandler())

__all__ = [
    "DirectoryMonitor",
    "EventCallback",
    "EventProcessor",
    "EventType",
    "FileEvent",
    "FileGuardEventHandler",
    "FileWatcher",
    "MonitoredTarget",
    "PathValidationError",
    "WatchSpec",
    "WatcherStatus",
    "validate_target_path",
]
