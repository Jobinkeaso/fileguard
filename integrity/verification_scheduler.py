"""Periodic SHA-256 verification scheduler for FileGuard Module 2."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, List, Optional

from monitoring.directory_monitor import DirectoryMonitor

from integrity.hash_engine import utc_now_iso
from integrity.integrity_checker import IntegrityChecker, VerificationSummary

logger = logging.getLogger(__name__)

PathsProvider = Callable[[], Iterable[str | Path]]
SummaryCallback = Callable[[VerificationSummary], None]


@dataclass(frozen=True)
class SchedulerStatus:
    """Snapshot of the periodic verification scheduler state."""

    running: bool
    interval_seconds: float
    runs_completed: int
    last_run_at: Optional[str]
    last_error: Optional[str]


class VerificationScheduler:
    """
    Runs periodic integrity verification scans on a background daemon thread
    and notifies subscribers of each VerificationSummary.
    """

    def __init__(
        self,
        integrity_checker: IntegrityChecker,
        interval_seconds: float = 60.0,
        directory_monitor: Optional[DirectoryMonitor] = None,
        paths_provider: Optional[PathsProvider] = None,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be greater than 0.")
        self.integrity_checker = integrity_checker
        self._interval_seconds = float(interval_seconds)
        self.directory_monitor = directory_monitor
        self.paths_provider = paths_provider

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._runs_completed = 0
        self._last_run_at: Optional[str] = None
        self._last_error: Optional[str] = None
        self._subscribers: List[SummaryCallback] = []

    def __enter__(self) -> "VerificationScheduler":
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()

    def subscribe(self, callback: SummaryCallback) -> None:
        """Register a callback to receive VerificationSummary after each scheduled scan."""
        if not callable(callback):
            raise TypeError("Summary callback must be callable.")
        with self._lock:
            if callback not in self._subscribers:
                self._subscribers.append(callback)

    def unsubscribe(self, callback: SummaryCallback) -> None:
        """Unregister a summary callback."""
        with self._lock:
            self._subscribers = [cb for cb in self._subscribers if cb != callback]

    def set_interval(self, interval_seconds: float) -> None:
        """Update periodic verification interval dynamically."""
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be greater than 0.")
        with self._lock:
            self._interval_seconds = float(interval_seconds)
        self._wake_event.set()

    def start(self, run_immediately: bool = False) -> bool:
        """Start the periodic verification thread safely."""
        with self._lock:
            if self._running and self._thread is not None and self._thread.is_alive():
                return True
            self._stop_event.clear()
            self._wake_event.clear()
            self._running = True
            self._thread = threading.Thread(
                target=self._loop,
                args=(run_immediately,),
                daemon=True,
                name="fileguard-integrity-scheduler",
            )
            self._thread.start()
            logger.info(
                "VerificationScheduler started (interval=%.2fs).",
                self._interval_seconds,
            )
            return True

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the periodic verification thread cleanly."""
        with self._lock:
            self._running = False
            self._stop_event.set()
            self._wake_event.set()
            thread = self._thread
            self._thread = None

        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            logger.info("VerificationScheduler stopped.")

    def run_now(self) -> VerificationSummary:
        """Execute an immediate verification pass synchronously."""
        monitored_paths = self.paths_provider() if self.paths_provider else None
        summary = self.integrity_checker.verify_all(
            monitored_paths=monitored_paths,
            directory_monitor=self.directory_monitor,
            emit=True,
        )
        with self._lock:
            self._runs_completed += 1
            self._last_run_at = summary.verification_time or utc_now_iso()
            self._last_error = None
            callbacks = list(self._subscribers)

        for cb in callbacks:
            try:
                cb(summary)
            except Exception as exc:
                logger.exception("Scheduler summary subscriber %r failed: %s", cb, exc)
        return summary

    def _loop(self, run_immediately: bool) -> None:
        if run_immediately:
            self._safe_run_once()

        while not self._stop_event.is_set():
            with self._lock:
                wait_time = self._interval_seconds
            triggered = self._wake_event.wait(timeout=wait_time)
            if self._stop_event.is_set():
                break
            if triggered:
                self._wake_event.clear()
                continue
            self._safe_run_once()

    def _safe_run_once(self) -> None:
        try:
            self.run_now()
        except Exception as exc:
            logger.exception("Periodic integrity verification scan failed: %s", exc)
            with self._lock:
                self._last_error = str(exc)

    def get_status(self) -> SchedulerStatus:
        """Return current scheduler state and execution metrics."""
        with self._lock:
            alive = self._thread is not None and self._thread.is_alive()
            return SchedulerStatus(
                running=self._running and alive,
                interval_seconds=self._interval_seconds,
                runs_completed=self._runs_completed,
                last_run_at=self._last_run_at,
                last_error=self._last_error,
            )
