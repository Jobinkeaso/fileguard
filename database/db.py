"""Thread-safe SQLite connection and parameterized query helpers."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence

_DB_LOCKS: Dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()


def _get_lock_for_path(db_path: str | Path) -> threading.RLock:
    key = str(Path(db_path).resolve(strict=False))
    with _LOCKS_GUARD:
        lock = _DB_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _DB_LOCKS[key] = lock
        return lock


def get_connection(db_path: str | Path) -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys and WAL mode."""
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


@contextmanager
def db_session(db_path: str | Path) -> Iterator[sqlite3.Connection]:
    """Thread-safe transactional context manager committing or rolling back automatically."""
    lock = _get_lock_for_path(db_path)
    with lock:
        conn = get_connection(db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def query_all(
    db_path: str | Path,
    sql: str,
    params: Sequence[Any] = (),
) -> List[Dict[str, Any]]:
    """Execute a parameterized SELECT query and return list of dicts."""
    with db_session(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(row) for row in rows]


def query_one(
    db_path: str | Path,
    sql: str,
    params: Sequence[Any] = (),
) -> Optional[Dict[str, Any]]:
    """Execute a parameterized SELECT query and return a single dict or None."""
    with db_session(db_path) as conn:
        row = conn.execute(sql, params).fetchone()
    return dict(row) if row is not None else None


def execute_write(
    db_path: str | Path,
    sql: str,
    params: Sequence[Any] = (),
) -> int:
    """Execute a parameterized INSERT/UPDATE/DELETE statement and return lastrowid or rowcount."""
    with db_session(db_path) as conn:
        cursor = conn.execute(sql, params)
        if sql.lstrip().upper().startswith("INSERT"):
            return int(cursor.lastrowid)
        return int(cursor.rowcount)


def execute_many(
    db_path: str | Path,
    sql: str,
    param_seq: Iterable[Sequence[Any]],
) -> int:
    """Execute a parameterized batch write inside a single transaction."""
    with db_session(db_path) as conn:
        cursor = conn.executemany(sql, param_seq)
        return int(cursor.rowcount)
