"""SQLite schema definition and automatic initialization for FileGuard Module 3."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from werkzeug.security import generate_password_hash

from database.db import db_session

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS Users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS Monitored_Directories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    recursive INTEGER NOT NULL DEFAULT 1 CHECK (recursive IN (0, 1)),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    added_by INTEGER REFERENCES Users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS Monitored_Files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    directory_id INTEGER REFERENCES Monitored_Directories(id) ON DELETE CASCADE,
    file_path TEXT NOT NULL UNIQUE,
    file_name TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0 CHECK (file_size >= 0),
    modified_time TEXT NOT NULL DEFAULT '',
    integrity_status TEXT NOT NULL DEFAULT 'unbaselined' CHECK (
        integrity_status IN ('verified', 'violation', 'missing', 'unbaselined', 'access_error')
    ),
    current_hash TEXT,
    last_verified_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS File_Baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    baseline_id TEXT NOT NULL UNIQUE,
    file_id INTEGER NOT NULL REFERENCES Monitored_Files(id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    file_name TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    file_size INTEGER NOT NULL DEFAULT 0 CHECK (file_size >= 0),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    is_current INTEGER NOT NULL DEFAULT 1 CHECK (is_current IN (0, 1)),
    approved_by_id INTEGER REFERENCES Users(id) ON DELETE SET NULL,
    approved_by TEXT NOT NULL,
    approved_role TEXT NOT NULL DEFAULT 'admin',
    approved_at TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS Security_Events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'created',
            'modified',
            'deleted',
            'renamed',
            'moved',
            'access_error',
            'service_started',
            'service_stopped',
            'service_interrupted',
            'integrity_violation',
            'unauthorized_baseline_attempt'
        )
    ),
    severity TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
    file_id INTEGER REFERENCES Monitored_Files(id) ON DELETE SET NULL,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    old_path TEXT,
    original_hash TEXT,
    current_hash TEXT,
    file_size INTEGER,
    integrity_status TEXT,
    change_type TEXT,
    details TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    resolved_by INTEGER REFERENCES Users(id) ON DELETE SET NULL,
    resolved_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS Audit_Logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER REFERENCES Users(id) ON DELETE SET NULL,
    actor_username TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS Application_Settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    updated_by INTEGER REFERENCES Users(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_monitored_files_dir ON Monitored_Files(directory_id);
CREATE INDEX IF NOT EXISTS idx_monitored_files_status ON Monitored_Files(integrity_status);
CREATE INDEX IF NOT EXISTS idx_baselines_file_current ON File_Baselines(file_id, is_current);
CREATE INDEX IF NOT EXISTS idx_baselines_path_current ON File_Baselines(file_path, is_current);
CREATE INDEX IF NOT EXISTS idx_events_created_at ON Security_Events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_severity ON Security_Events(severity);
CREATE INDEX IF NOT EXISTS idx_events_status ON Security_Events(status);
CREATE INDEX IF NOT EXISTS idx_audit_created_at ON Audit_Logs(created_at DESC);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def init_database(
    db_path: str | Path,
    config: Optional[Any] = None,
    seed_defaults: bool = True,
) -> Path:
    """
    Create all 7 FileGuard SQLite tables, indexes, default settings, and initial users.

    Safe to call repeatedly (idempotent).
    """
    resolved_db = Path(db_path).resolve(strict=False)
    now = _utc_now_iso()

    with db_session(resolved_db) as conn:
        conn.executescript(SCHEMA_SQL)

        if not seed_defaults:
            return resolved_db

        default_settings = {
            "verification_interval_seconds": (
                str(getattr(config, "VERIFICATION_INTERVAL_SECONDS", 60.0)),
                "Interval in seconds between scheduled SHA-256 integrity checks.",
            ),
            "debounce_seconds": (
                str(getattr(config, "DEBOUNCE_SECONDS", 0.25)),
                "Event debounce window in seconds for duplicate filesystem notifications.",
            ),
            "auto_start_monitoring": (
                "true" if getattr(config, "AUTO_START_MONITORING", False) else "false",
                "Whether Watchdog file monitoring starts automatically with the backend.",
            ),
            "auto_start_scheduler": (
                "true" if getattr(config, "AUTO_START_SCHEDULER", False) else "false",
                "Whether periodic integrity verification starts automatically with the backend.",
            ),
            "suspicious_extensions": (
                ".exe,.dll,.bat,.cmd,.ps1,.vbs,.js,.py,.sh,.msi,.scr",
                "Comma-separated file extensions treated as High severity on creation.",
            ),
        }

        for key, (val, desc) in default_settings.items():
            conn.execute(
                """
                INSERT OR IGNORE INTO Application_Settings (key, value, description, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (key, val, desc, now),
            )

        user_count = conn.execute("SELECT COUNT(*) AS cnt FROM Users").fetchone()["cnt"]
        if user_count == 0:
            admin_user = getattr(config, "BOOTSTRAP_ADMIN_USERNAME", "admin")
            admin_email = getattr(config, "BOOTSTRAP_ADMIN_EMAIL", "admin@fileguard.local")
            admin_pw = getattr(config, "BOOTSTRAP_ADMIN_PASSWORD", "FileGuard!Admin2026")

            viewer_user = getattr(config, "BOOTSTRAP_VIEWER_USERNAME", "analyst")
            viewer_email = getattr(config, "BOOTSTRAP_VIEWER_EMAIL", "analyst@fileguard.local")
            viewer_pw = getattr(config, "BOOTSTRAP_VIEWER_PASSWORD", "FileGuard!Viewer2026")

            conn.execute(
                """
                INSERT INTO Users (username, email, password_hash, role, is_active, created_at, updated_at)
                VALUES (?, ?, ?, 'admin', 1, ?, ?)
                """,
                (admin_user, admin_email, generate_password_hash(admin_pw), now, now),
            )
            conn.execute(
                """
                INSERT INTO Users (username, email, password_hash, role, is_active, created_at, updated_at)
                VALUES (?, ?, ?, 'viewer', 1, ?, ?)
                """,
                (viewer_user, viewer_email, generate_password_hash(viewer_pw), now, now),
            )

            prev_hash = "0" * 64
            details = "Initialized FileGuard SQLite schema and bootstrap accounts."
            payload = f"{prev_hash}|{now}|system|database_initialized|system|0|{details}|"
            record_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO Audit_Logs
                (actor_id, actor_username, action, target_type, target_id, details, ip_address, prev_hash, record_hash, created_at)
                VALUES (NULL, 'system', 'database_initialized', 'system', '0', ?, '', ?, ?, ?)
                """,
                (details, prev_hash, record_hash, now),
            )

    return resolved_db


if __name__ == "__main__":
    from config import Config

    path = init_database(Config.DATABASE_PATH, config=Config)
    print(f"FileGuard SQLite database initialized at: {path}")
