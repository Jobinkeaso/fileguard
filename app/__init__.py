"""Flask application factory and integrated FileGuard runtime wiring (Modules 1, 2, 3)."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from flask import Flask, g, jsonify, request, session
from werkzeug.exceptions import HTTPException

from config import Config, build_config
from database.init_db import init_database
from database.models import (
    SQLiteBaselineStore,
    get_user_by_id,
    list_monitored_directories,
    record_monitoring_event,
    record_verification_result,
)
from integrity.baseline_manager import BaselineManager
from integrity.hash_engine import HashEngine
from integrity.integrity_checker import IntegrityChecker
from integrity.verification_scheduler import VerificationScheduler
from monitoring.directory_monitor import DirectoryMonitor, PathValidationError
from monitoring.event_processor import EventProcessor, EventType, FileEvent
from monitoring.file_watcher import FileWatcher

logger = logging.getLogger(__name__)


@dataclass
class FileGuardRuntime:
    """Holds initialized Module 1, 2, and 3 components attached to the Flask app."""

    db_path: Path
    config: Config
    baseline_store: SQLiteBaselineStore
    hash_engine: HashEngine
    baseline_manager: BaselineManager
    integrity_checker: IntegrityChecker
    directory_monitor: DirectoryMonitor
    event_processor: EventProcessor
    file_watcher: FileWatcher
    verification_scheduler: VerificationScheduler

    def shutdown(self) -> None:
        """Stop background monitoring and scheduler threads gracefully."""
        try:
            self.verification_scheduler.stop()
        except Exception as exc:
            logger.warning("Error stopping verification scheduler: %s", exc)
        try:
            self.file_watcher.stop()
        except Exception as exc:
            logger.warning("Error stopping file watcher: %s", exc)


def get_runtime(app: Flask) -> FileGuardRuntime:
    """Retrieve the FileGuardRuntime attached to a Flask application."""
    return app.extensions["fileguard"]


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated user session for protected endpoints."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if g.get("current_user") is None:
            return jsonify({"error": "Authentication required."}), 401
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require an authenticated administrator session."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = g.get("current_user")
        if user is None:
            return jsonify({"error": "Authentication required."}), 401
        if str(user.get("role", "")).lower() != "admin":
            return jsonify({"error": "Administrator privileges required."}), 403
        return fn(*args, **kwargs)

    return wrapper


def _build_runtime(cfg: Config) -> FileGuardRuntime:
    db_path = init_database(cfg.DATABASE_PATH, config=cfg)

    baseline_store = SQLiteBaselineStore(db_path)
    hash_engine = HashEngine(allowed_roots=cfg.ALLOWED_MONITOR_ROOTS)
    baseline_manager = BaselineManager(store=baseline_store, hash_engine=hash_engine)

    integrity_checker = IntegrityChecker(
        baseline_manager=baseline_manager,
        hash_engine=hash_engine,
        persist_result_fn=lambda result: record_verification_result(db_path, result),
    )

    directory_monitor = DirectoryMonitor(allowed_roots=cfg.ALLOWED_MONITOR_ROOTS)
    for dir_row in list_monitored_directories(db_path, active_only=True):
        try:
            directory_monitor.add_directory(
                dir_row["path"], recursive=bool(dir_row["recursive"])
            )
        except PathValidationError as exc:
            logger.warning(
                "Skipping persisted directory '%s' on startup: %s",
                dir_row["path"],
                exc,
            )

    event_processor = EventProcessor(
        debounce_seconds=cfg.DEBOUNCE_SECONDS,
        async_dispatch=True,
    )
    file_watcher = FileWatcher(
        directory_monitor=directory_monitor,
        event_processor=event_processor,
        allowed_roots=cfg.ALLOWED_MONITOR_ROOTS,
    )

    def _on_monitor_event(event: FileEvent) -> None:
        if event.event_type in (
            EventType.SERVICE_STARTED,
            EventType.SERVICE_STOPPED,
            EventType.SERVICE_INTERRUPTED,
        ):
            record_monitoring_event(db_path, event)
            return
        integrity_checker.handle_monitoring_event(event)

    file_watcher.subscribe(_on_monitor_event)

    verification_scheduler = VerificationScheduler(
        integrity_checker=integrity_checker,
        interval_seconds=cfg.VERIFICATION_INTERVAL_SECONDS,
        directory_monitor=directory_monitor,
    )

    if cfg.AUTO_START_MONITORING:
        file_watcher.start()
    if cfg.AUTO_START_SCHEDULER:
        verification_scheduler.start()

    return FileGuardRuntime(
        db_path=db_path,
        config=cfg,
        baseline_store=baseline_store,
        hash_engine=hash_engine,
        baseline_manager=baseline_manager,
        integrity_checker=integrity_checker,
        directory_monitor=directory_monitor,
        event_processor=event_processor,
        file_watcher=file_watcher,
        verification_scheduler=verification_scheduler,
    )


def create_app(config_overrides: Optional[Dict[str, Any]] = None) -> Flask:
    """Create and configure the integrated FileGuard Flask application."""
    cfg = build_config(config_overrides)

    app = Flask(__name__)
    app.config["SECRET_KEY"] = cfg.SECRET_KEY
    app.config["TESTING"] = bool(getattr(cfg, "TESTING", False))
    app.config["DEBUG"] = bool(getattr(cfg, "DEBUG", False))
    app.json.sort_keys = cfg.JSON_SORT_KEYS
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    runtime = _build_runtime(cfg)
    app.extensions["fileguard"] = runtime
    app.config["DATABASE_PATH"] = str(runtime.db_path)

    @app.before_request
    def _load_current_user() -> None:
        user_id = session.get("user_id")
        if user_id is not None:
            user = get_user_by_id(runtime.db_path, int(user_id))
            if user and user.get("is_active"):
                g.current_user = user
                return
            session.pop("user_id", None)
        g.current_user = None

    from app.api import api_bp
    from app.routes import routes_bp

    app.register_blueprint(routes_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    @app.errorhandler(HTTPException)
    def _handle_http_exception(exc: HTTPException):
        return jsonify({"error": exc.description or exc.name}), exc.code or 500

    @app.errorhandler(Exception)
    def _handle_unexpected_exception(exc: Exception):
        logger.exception("Unhandled backend error on %s: %s", request.path, exc)
        return jsonify({"error": "Internal server error."}), 500

    return app
