"""Environment-based configuration for FileGuard Module 3 (Backend & Database)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=False)


def _parse_bool(value: Optional[str], default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: Optional[str], default: int, minimum: int = 1) -> int:
    if value is None:
        return default
    try:
        return max(int(value.strip()), minimum)
    except ValueError:
        return default


def _parse_float(value: Optional[str], default: float, minimum: float = 0.0) -> float:
    if value is None:
        return default
    try:
        return max(float(value.strip()), minimum)
    except ValueError:
        return default


def _resolve_path(raw: str, base: Path = BASE_DIR) -> Path:
    candidate = Path(raw.strip())
    if not candidate.is_absolute():
        candidate = base / candidate
    return candidate.resolve(strict=False)


def parse_allowed_roots(raw_roots: Optional[str], base: Path = BASE_DIR) -> List[Path]:
    """Parse authorized root directories from environment configuration."""
    if not raw_roots or not raw_roots.strip():
        return [(base / "monitored_workspace").resolve(strict=False)]

    sep = os.pathsep if os.pathsep in raw_roots else ","
    roots: List[Path] = []
    for item in raw_roots.split(sep):
        cleaned = item.strip()
        if cleaned:
            roots.append(_resolve_path(cleaned, base=base))
    return roots or [(base / "monitored_workspace").resolve(strict=False)]


class Config:
    """Default production/development Flask & SQLite configuration."""

    BASE_DIR: Path = BASE_DIR
    SECRET_KEY: str = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    JSON_SORT_KEYS: bool = False

    HOST: str = os.environ.get("FLASK_HOST", "127.0.0.1")
    PORT: int = _parse_int(os.environ.get("FLASK_PORT"), 5000, minimum=1)
    DEBUG: bool = _parse_bool(os.environ.get("FLASK_DEBUG"), False)
    TESTING: bool = False

    DATABASE_PATH: Path = _resolve_path(
        os.environ.get("DATABASE_PATH", "data/fileguard.db")
    )
    REPORTS_DIR: Path = _resolve_path(
        os.environ.get("REPORTS_DIR", "reports")
    )
    ALLOWED_MONITOR_ROOTS: List[Path] = parse_allowed_roots(
        os.environ.get("ALLOWED_MONITOR_ROOTS", "monitored_workspace")
    )

    AUTO_START_MONITORING: bool = _parse_bool(
        os.environ.get("AUTO_START_MONITORING"), False
    )
    AUTO_START_SCHEDULER: bool = _parse_bool(
        os.environ.get("AUTO_START_SCHEDULER"), False
    )
    VERIFICATION_INTERVAL_SECONDS: float = _parse_float(
        os.environ.get("VERIFICATION_INTERVAL_SECONDS"), 60.0, minimum=1.0
    )
    DEBOUNCE_SECONDS: float = _parse_float(
        os.environ.get("DEBOUNCE_SECONDS"), 0.25, minimum=0.0
    )

    # Bootstrap users (seeded only if Users table is empty)
    BOOTSTRAP_ADMIN_USERNAME: str = os.environ.get("FILEGUARD_ADMIN_USER", "admin")
    BOOTSTRAP_ADMIN_EMAIL: str = os.environ.get(
        "FILEGUARD_ADMIN_EMAIL", "admin@fileguard.local"
    )
    BOOTSTRAP_ADMIN_PASSWORD: str = os.environ.get(
        "FILEGUARD_ADMIN_PASSWORD", "FileGuard!Admin2026"
    )

    BOOTSTRAP_VIEWER_USERNAME: str = os.environ.get("FILEGUARD_VIEWER_USER", "analyst")
    BOOTSTRAP_VIEWER_EMAIL: str = os.environ.get(
        "FILEGUARD_VIEWER_EMAIL", "analyst@fileguard.local"
    )
    BOOTSTRAP_VIEWER_PASSWORD: str = os.environ.get(
        "FILEGUARD_VIEWER_PASSWORD", "FileGuard!Viewer2026"
    )

    # SMTP Alert Notification Settings (credentials strictly via environment variables)
    SMTP_ENABLED: bool = _parse_bool(os.environ.get("SMTP_ENABLED"), False)
    SMTP_HOST: str = os.environ.get("SMTP_HOST", "").strip()
    SMTP_PORT: int = _parse_int(os.environ.get("SMTP_PORT"), 587, minimum=1)
    SMTP_USE_TLS: bool = _parse_bool(os.environ.get("SMTP_USE_TLS"), True)
    SMTP_USE_SSL: bool = _parse_bool(os.environ.get("SMTP_USE_SSL"), False)
    SMTP_USERNAME: str = os.environ.get("SMTP_USERNAME", "").strip()
    SMTP_PASSWORD: str = os.environ.get("SMTP_PASSWORD", "")
    SMTP_FROM: str = os.environ.get("SMTP_FROM", "fileguard-alerts@localhost").strip()
    SMTP_TO: str = os.environ.get("SMTP_TO", "").strip()
    SMTP_MIN_SEVERITY: str = (
        os.environ.get("SMTP_MIN_SEVERITY", "Critical").strip() or "Critical"
    )
    SMTP_TIMEOUT_SECONDS: int = _parse_int(
        os.environ.get("SMTP_TIMEOUT_SECONDS"), 15, minimum=1
    )


def build_config(overrides: Optional[Dict[str, Any]] = None) -> Config:
    """Create a fresh Config instance optionally merged with overrides."""
    cfg = Config()
    if overrides:
        for key, value in overrides.items():
            setattr(cfg, key, value)
    return cfg
