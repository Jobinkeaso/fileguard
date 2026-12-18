"""Flask application factory and integrated FileGuard runtime wiring (Modules 1, 2, 3)."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from alerts import AlertHistoryService, AlertManager
from audit import AuditLogger, AuditVerifier
from config import Config, build_config
from database.init_db import init_database
from database.models import (
    SQLiteBaselineStore,
    list_monitored_directories,
)
from integrity.baseline_manager import BaselineManager
from integrity.hash_engine import HashEngine
from integrity.integrity_checker import IntegrityChecker
from integrity.verification_scheduler import VerificationScheduler
from modules import SecurityReportGenerator
from monitoring.directory_monitor import DirectoryMonitor, PathValidationError
from monitoring.event_processor import EventProcessor, EventType, FileEvent
from monitoring.file_watcher import FileWatcher
from notifications import EmailNotificationService, SMTPConfig
from security.authentication import configure_session_security
from security.authorization import admin_required, login_required, permission_required, role_required

logger = logging.getLogger(__name__)


@dataclass
class FileGuardRuntime:
    """Holds initialized Module 1–5 components attached to the Flask app."""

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
    email_service: EmailNotificationService
    alert_manager: AlertManager
    alert_history: AlertHistoryService
    audit_logger: AuditLogger
    audit_verifier: AuditVerifier
    report_generator: SecurityReportGenerator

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


def _build_runtime(cfg: Config) -> FileGuardRuntime:
    db_path = init_database(cfg.DATABASE_PATH, config=cfg)

    smtp_cfg = SMTPConfig(
        enabled=cfg.SMTP_ENABLED,
        host=cfg.SMTP_HOST,
        port=cfg.SMTP_PORT,
        use_tls=cfg.SMTP_USE_TLS,
        use_ssl=cfg.SMTP_USE_SSL,
        username=cfg.SMTP_USERNAME,
        password=cfg.SMTP_PASSWORD,
        sender=cfg.SMTP_FROM,
        recipients=tuple(
            r.strip() for r in str(cfg.SMTP_TO).split(",") if r.strip()
        ),
        min_severity=cfg.SMTP_MIN_SEVERITY,
        timeout_seconds=cfg.SMTP_TIMEOUT_SECONDS,
    )
    email_service = EmailNotificationService(config=smtp_cfg)
    alert_manager = AlertManager(db_path=db_path, email_service=email_service)
    alert_history = AlertHistoryService(db_path=db_path)
    audit_logger = AuditLogger(db_path=db_path)
    audit_verifier = AuditVerifier(db_path=db_path)
    report_generator = SecurityReportGenerator(
        db_path=db_path, reports_dir=cfg.REPORTS_DIR
    )

    baseline_store = SQLiteBaselineStore(db_path)
    hash_engine = HashEngine(allowed_roots=cfg.ALLOWED_MONITOR_ROOTS)
    baseline_manager = BaselineManager(store=baseline_store, hash_engine=hash_engine)

    integrity_checker = IntegrityChecker(
        baseline_manager=baseline_manager,
        hash_engine=hash_engine,
        persist_result_fn=alert_manager.handle_verification_result,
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
            alert_manager.handle_monitoring_event(event)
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
        email_service=email_service,
        alert_manager=alert_manager,
        alert_history=alert_history,
        audit_logger=audit_logger,
        audit_verifier=audit_verifier,
        report_generator=report_generator,
    )


def create_app(config_overrides: Optional[Dict[str, Any]] = None) -> Flask:
    """Create and configure the integrated FileGuard Flask application."""
    cfg = build_config(config_overrides)
    root_dir = Path(__file__).resolve().parent.parent
    template_dir = root_dir / "templates"
    static_dir = root_dir / "static"

    app = Flask(
        __name__,
        template_folder=str(template_dir),
        static_folder=str(static_dir),
    )
    app.config["SECRET_KEY"] = cfg.SECRET_KEY
    app.config["TESTING"] = bool(getattr(cfg, "TESTING", False))
    app.config["DEBUG"] = bool(getattr(cfg, "DEBUG", False))
    app.json.sort_keys = cfg.JSON_SORT_KEYS

    runtime = _build_runtime(cfg)
    app.extensions["fileguard"] = runtime
    app.config["DATABASE_PATH"] = str(runtime.db_path)

    configure_session_security(app, runtime.db_path)

    @app.context_processor
    def _inject_runtime_status() -> Dict[str, Any]:
        return {
            "watcher_running": runtime.file_watcher.get_status().running,
        }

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
