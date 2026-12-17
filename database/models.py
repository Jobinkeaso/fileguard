"""Reusable database models, repositories, and Module 1/2 integration adapters."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from werkzeug.security import check_password_hash, generate_password_hash

from database.db import db_session, execute_write, query_all, query_one
from database.init_db import _utc_now_iso
from integrity.baseline_manager import BaselineDatabaseInterface, BaselineRecord
from integrity.integrity_checker import IntegrityStatus, VerificationResult
from monitoring.event_processor import EventType, FileEvent

VALID_ROLES = ("admin", "viewer")
VALID_SEVERITIES = ("Critical", "High", "Medium", "Low")
VALID_EVENT_STATUSES = ("open", "acknowledged", "resolved")
VALID_INTEGRITY_STATUSES = tuple(IntegrityStatus.ALL)
GENESIS_HASH = "0" * 64


# ---------------------------------------------------------------------------
# Audit Logging (Hash-chained for tamper detection)
# ---------------------------------------------------------------------------


def _compute_audit_hash(
    prev_hash: str,
    created_at: str,
    actor_username: str,
    action: str,
    target_type: str,
    target_id: str,
    details: str,
    ip_address: str,
) -> str:
    payload = (
        f"{prev_hash}|{created_at}|{actor_username}|{action}|"
        f"{target_type}|{target_id}|{details}|{ip_address}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_audit_log(
    db_path: str | Path,
    actor_username: str,
    action: str,
    target_type: str = "",
    target_id: str | int = "",
    details: str = "",
    actor_id: Optional[int] = None,
    ip_address: str = "",
) -> Dict[str, Any]:
    """Insert a hash-chained audit record into Audit_Logs and return the created row."""
    now = _utc_now_iso()
    target_id_str = str(target_id) if target_id is not None else ""

    with db_session(db_path) as conn:
        last_row = conn.execute(
            "SELECT record_hash FROM Audit_Logs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = last_row["record_hash"] if last_row else GENESIS_HASH
        record_hash = _compute_audit_hash(
            prev_hash=prev_hash,
            created_at=now,
            actor_username=actor_username,
            action=action,
            target_type=target_type,
            target_id=target_id_str,
            details=details,
            ip_address=ip_address,
        )
        cursor = conn.execute(
            """
            INSERT INTO Audit_Logs (
                actor_id, actor_username, action, target_type, target_id,
                details, ip_address, prev_hash, record_hash, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                actor_id,
                actor_username,
                action,
                target_type,
                target_id_str,
                details,
                ip_address,
                prev_hash,
                record_hash,
                now,
            ),
        )
        row_id = int(cursor.lastrowid)
        created = conn.execute(
            "SELECT * FROM Audit_Logs WHERE id = ?", (row_id,)
        ).fetchone()
        return dict(created)


def list_audit_logs(
    db_path: str | Path,
    search: str = "",
    action: str = "",
    actor: str = "",
    limit: int = 100,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    """Retrieve and filter Audit_Logs entries in reverse chronological order."""
    sql = "SELECT * FROM Audit_Logs WHERE 1=1"
    params: List[Any] = []

    if action.strip():
        sql += " AND action = ?"
        params.append(action.strip())
    if actor.strip():
        sql += " AND actor_username = ?"
        params.append(actor.strip())
    if search.strip():
        like = f"%{search.strip()}%"
        sql += " AND (actor_username LIKE ? OR action LIKE ? OR details LIKE ? OR target_id LIKE ?)"
        params.extend([like, like, like, like])

    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params.extend([max(1, min(int(limit), 1000)), max(0, int(offset))])
    return query_all(db_path, sql, params)


def verify_audit_chain(db_path: str | Path) -> Dict[str, Any]:
    """Verify integrity of the SHA-256 hash chain across all Audit_Logs rows."""
    rows = query_all(db_path, "SELECT * FROM Audit_Logs ORDER BY id ASC")
    total = len(rows)
    if total == 0:
        return {
            "valid": True,
            "total_records": 0,
            "broken_at_id": None,
            "reason": "No audit logs recorded.",
        }

    expected_prev = GENESIS_HASH
    for row in rows:
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "total_records": total,
                "broken_at_id": row["id"],
                "reason": f"Chain link mismatch at audit record #{row['id']}.",
            }
        recomputed = _compute_audit_hash(
            prev_hash=row["prev_hash"],
            created_at=row["created_at"],
            actor_username=row["actor_username"],
            action=row["action"],
            target_type=row["target_type"],
            target_id=row["target_id"],
            details=row["details"],
            ip_address=row["ip_address"],
        )
        if row["record_hash"] != recomputed:
            return {
                "valid": False,
                "total_records": total,
                "broken_at_id": row["id"],
                "reason": f"Hash tampering detected at audit record #{row['id']}.",
            }
        expected_prev = row["record_hash"]

    return {
        "valid": True,
        "total_records": total,
        "broken_at_id": None,
        "reason": f"All {total} audit records verified intact.",
    }


# ---------------------------------------------------------------------------
# Users CRUD
# ---------------------------------------------------------------------------


def create_user(
    db_path: str | Path,
    username: str,
    email: str,
    password: str,
    role: str = "viewer",
) -> Dict[str, Any]:
    """Insert a new user with hashed password."""
    clean_user = username.strip()
    clean_email = email.strip()
    clean_role = role.strip().lower()

    if len(clean_user) < 3:
        raise ValueError("Username must be at least 3 characters.")
    if "@" not in clean_email:
        raise ValueError("A valid email address is required.")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")
    if clean_role not in VALID_ROLES:
        raise ValueError(f"Role must be one of {VALID_ROLES}.")

    now = _utc_now_iso()
    pw_hash = generate_password_hash(password)
    user_id = execute_write(
        db_path,
        """
        INSERT INTO Users (username, email, password_hash, role, is_active, created_at, updated_at)
        VALUES (?, ?, ?, ?, 1, ?, ?)
        """,
        (clean_user, clean_email, pw_hash, clean_role, now, now),
    )
    return get_user_by_id(db_path, user_id)  # type: ignore[return-value]


def get_user_by_id(db_path: str | Path, user_id: int) -> Optional[Dict[str, Any]]:
    return query_one(
        db_path,
        """
        SELECT id, username, email, role, is_active, created_at, updated_at, last_login_at
        FROM Users WHERE id = ?
        """,
        (user_id,),
    )


def get_user_by_username(db_path: str | Path, username: str) -> Optional[Dict[str, Any]]:
    return query_one(
        db_path,
        """
        SELECT id, username, email, role, is_active, created_at, updated_at, last_login_at
        FROM Users WHERE username = ?
        """,
        (username.strip(),),
    )


def verify_user_credentials(
    db_path: str | Path, username: str, password: str
) -> Optional[Dict[str, Any]]:
    """Verify username and password, updating last_login_at on success."""
    row = query_one(
        db_path, "SELECT * FROM Users WHERE username = ?", (username.strip(),)
    )
    if not row or not row["is_active"]:
        return None
    if not check_password_hash(row["password_hash"], password):
        return None

    now = _utc_now_iso()
    execute_write(
        db_path,
        "UPDATE Users SET last_login_at = ?, updated_at = ? WHERE id = ?",
        (now, now, row["id"]),
    )
    return get_user_by_id(db_path, int(row["id"]))


def list_users(
    db_path: str | Path, role: str = "", search: str = ""
) -> List[Dict[str, Any]]:
    sql = """
        SELECT id, username, email, role, is_active, created_at, updated_at, last_login_at
        FROM Users WHERE 1=1
    """
    params: List[Any] = []
    if role.strip():
        sql += " AND role = ?"
        params.append(role.strip().lower())
    if search.strip():
        like = f"%{search.strip()}%"
        sql += " AND (username LIKE ? OR email LIKE ?)"
        params.extend([like, like])
    sql += " ORDER BY id ASC"
    return query_all(db_path, sql, params)


def update_user(
    db_path: str | Path,
    user_id: int,
    role: Optional[str] = None,
    is_active: Optional[bool] = None,
    email: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    existing = get_user_by_id(db_path, user_id)
    if not existing:
        return None

    new_role = existing["role"]
    if role is not None:
        cleaned = role.strip().lower()
        if cleaned not in VALID_ROLES:
            raise ValueError(f"Role must be one of {VALID_ROLES}.")
        new_role = cleaned

    new_active = existing["is_active"] if is_active is None else (1 if is_active else 0)
    new_email = existing["email"] if email is None else email.strip()
    now = _utc_now_iso()
    execute_write(
        db_path,
        "UPDATE Users SET role = ?, is_active = ?, email = ?, updated_at = ? WHERE id = ?",
        (new_role, new_active, new_email, now, user_id),
    )
    return get_user_by_id(db_path, user_id)


def delete_user(db_path: str | Path, user_id: int) -> bool:
    affected = execute_write(db_path, "DELETE FROM Users WHERE id = ?", (user_id,))
    return affected > 0


# ---------------------------------------------------------------------------
# Monitored_Directories CRUD
# ---------------------------------------------------------------------------


def add_monitored_directory(
    db_path: str | Path,
    path: str,
    label: str = "",
    recursive: bool = True,
    added_by: Optional[int] = None,
) -> Dict[str, Any]:
    clean_path = str(Path(path).resolve(strict=False))
    clean_label = label.strip() or Path(clean_path).name
    now = _utc_now_iso()
    dir_id = execute_write(
        db_path,
        """
        INSERT INTO Monitored_Directories (path, label, recursive, is_active, added_by, created_at, updated_at)
        VALUES (?, ?, ?, 1, ?, ?, ?)
        """,
        (clean_path, clean_label, 1 if recursive else 0, added_by, now, now),
    )
    return get_monitored_directory(db_path, dir_id)  # type: ignore[return-value]


def get_monitored_directory(
    db_path: str | Path, directory_id: int
) -> Optional[Dict[str, Any]]:
    return query_one(
        db_path,
        """
        SELECT md.*, u.username AS added_by_username
        FROM Monitored_Directories md
        LEFT JOIN Users u ON md.added_by = u.id
        WHERE md.id = ?
        """,
        (directory_id,),
    )


def get_monitored_directory_by_path(
    db_path: str | Path, path: str
) -> Optional[Dict[str, Any]]:
    clean_path = str(Path(path).resolve(strict=False))
    return query_one(
        db_path,
        "SELECT * FROM Monitored_Directories WHERE path = ?",
        (clean_path,),
    )


def list_monitored_directories(
    db_path: str | Path,
    active_only: Optional[bool] = None,
    search: str = "",
) -> List[Dict[str, Any]]:
    sql = """
        SELECT md.*, u.username AS added_by_username,
               (SELECT COUNT(*) FROM Monitored_Files mf WHERE mf.directory_id = md.id) AS file_count
        FROM Monitored_Directories md
        LEFT JOIN Users u ON md.added_by = u.id
        WHERE 1=1
    """
    params: List[Any] = []
    if active_only is not None:
        sql += " AND md.is_active = ?"
        params.append(1 if active_only else 0)
    if search.strip():
        like = f"%{search.strip()}%"
        sql += " AND (md.path LIKE ? OR md.label LIKE ?)"
        params.extend([like, like])
    sql += " ORDER BY md.id DESC"
    return query_all(db_path, sql, params)


def update_monitored_directory(
    db_path: str | Path,
    directory_id: int,
    label: Optional[str] = None,
    recursive: Optional[bool] = None,
    is_active: Optional[bool] = None,
) -> Optional[Dict[str, Any]]:
    existing = get_monitored_directory(db_path, directory_id)
    if not existing:
        return None
    new_label = existing["label"] if label is None else label.strip()
    new_rec = existing["recursive"] if recursive is None else (1 if recursive else 0)
    new_active = existing["is_active"] if is_active is None else (1 if is_active else 0)
    now = _utc_now_iso()
    execute_write(
        db_path,
        """
        UPDATE Monitored_Directories
        SET label = ?, recursive = ?, is_active = ?, updated_at = ?
        WHERE id = ?
        """,
        (new_label, new_rec, new_active, now, directory_id),
    )
    return get_monitored_directory(db_path, directory_id)


def remove_monitored_directory(db_path: str | Path, directory_id: int) -> bool:
    affected = execute_write(
        db_path, "DELETE FROM Monitored_Directories WHERE id = ?", (directory_id,)
    )
    return affected > 0


# ---------------------------------------------------------------------------
# Monitored_Files CRUD & Integrity Tracking
# ---------------------------------------------------------------------------


def _find_matching_directory_id(conn: Any, file_path: str) -> Optional[int]:
    rows = conn.execute("SELECT id, path, recursive FROM Monitored_Directories").fetchall()
    candidate = Path(file_path).resolve(strict=False)
    best_id: Optional[int] = None
    best_len = -1
    for row in rows:
        dir_p = Path(row["path"]).resolve(strict=False)
        try:
            rel = candidate.relative_to(dir_p)
        except ValueError:
            continue
        if not row["recursive"] and len(rel.parts) > 1:
            continue
        if len(str(dir_p)) > best_len:
            best_len = len(str(dir_p))
            best_id = int(row["id"])
    return best_id


def upsert_monitored_file(
    db_path: str | Path,
    file_path: str,
    file_name: Optional[str] = None,
    file_size: int = 0,
    modified_time: str = "",
    integrity_status: str = IntegrityStatus.UNBASELINED,
    current_hash: Optional[str] = None,
    directory_id: Optional[int] = None,
    last_verified_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Insert or update a Monitored_Files record safely."""
    if integrity_status not in VALID_INTEGRITY_STATUSES:
        raise ValueError(f"Invalid integrity_status: {integrity_status}")

    canonical = str(Path(file_path).resolve(strict=False))
    resolved_name = file_name or Path(canonical).name
    now = _utc_now_iso()
    verified_at = last_verified_at or now
    safe_size = max(0, int(file_size))

    with db_session(db_path) as conn:
        resolved_dir_id = (
            directory_id
            if directory_id is not None
            else _find_matching_directory_id(conn, canonical)
        )
        existing = conn.execute(
            "SELECT id FROM Monitored_Files WHERE file_path = ?", (canonical,)
        ).fetchone()

        if existing:
            file_id = int(existing["id"])
            conn.execute(
                """
                UPDATE Monitored_Files
                SET directory_id = COALESCE(?, directory_id),
                    file_name = ?,
                    file_size = ?,
                    modified_time = COALESCE(NULLIF(?, ''), modified_time),
                    integrity_status = ?,
                    current_hash = ?,
                    last_verified_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    resolved_dir_id,
                    resolved_name,
                    safe_size,
                    modified_time,
                    integrity_status,
                    current_hash,
                    verified_at,
                    now,
                    file_id,
                ),
            )
        else:
            cursor = conn.execute(
                """
                INSERT INTO Monitored_Files (
                    directory_id, file_path, file_name, file_size, modified_time,
                    integrity_status, current_hash, last_verified_at, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    resolved_dir_id,
                    canonical,
                    resolved_name,
                    safe_size,
                    modified_time,
                    integrity_status,
                    current_hash,
                    verified_at,
                    now,
                    now,
                ),
            )
            file_id = int(cursor.lastrowid)

    return get_monitored_file(db_path, file_id)  # type: ignore[return-value]


def get_monitored_file(db_path: str | Path, file_id: int) -> Optional[Dict[str, Any]]:
    return query_one(
        db_path,
        """
        SELECT mf.*,
               fb.sha256_hash AS baseline_hash,
               fb.version AS baseline_version,
               fb.approved_by AS baseline_approved_by,
               fb.approved_at AS baseline_approved_at,
               md.label AS directory_label
        FROM Monitored_Files mf
        LEFT JOIN File_Baselines fb ON fb.file_id = mf.id AND fb.is_current = 1
        LEFT JOIN Monitored_Directories md ON md.id = mf.directory_id
        WHERE mf.id = ?
        """,
        (file_id,),
    )


def get_monitored_file_by_path(
    db_path: str | Path, file_path: str
) -> Optional[Dict[str, Any]]:
    canonical = str(Path(file_path).resolve(strict=False))
    return query_one(
        db_path,
        """
        SELECT mf.*,
               fb.sha256_hash AS baseline_hash,
               fb.version AS baseline_version,
               fb.approved_by AS baseline_approved_by,
               fb.approved_at AS baseline_approved_at,
               md.label AS directory_label
        FROM Monitored_Files mf
        LEFT JOIN File_Baselines fb ON fb.file_id = mf.id AND fb.is_current = 1
        LEFT JOIN Monitored_Directories md ON md.id = mf.directory_id
        WHERE mf.file_path = ?
        """,
        (canonical,),
    )


def list_monitored_files(
    db_path: str | Path,
    integrity_status: str = "",
    directory_id: Optional[int] = None,
    search: str = "",
    limit: int = 200,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    sql = """
        SELECT mf.*,
               fb.sha256_hash AS baseline_hash,
               fb.version AS baseline_version,
               fb.approved_by AS baseline_approved_by,
               fb.approved_at AS baseline_approved_at,
               md.label AS directory_label
        FROM Monitored_Files mf
        LEFT JOIN File_Baselines fb ON fb.file_id = mf.id AND fb.is_current = 1
        LEFT JOIN Monitored_Directories md ON md.id = mf.directory_id
        WHERE 1=1
    """
    params: List[Any] = []
    if integrity_status.strip():
        sql += " AND mf.integrity_status = ?"
        params.append(integrity_status.strip())
    if directory_id is not None:
        sql += " AND mf.directory_id = ?"
        params.append(int(directory_id))
    if search.strip():
        like = f"%{search.strip()}%"
        sql += " AND (mf.file_name LIKE ? OR mf.file_path LIKE ?)"
        params.extend([like, like])

    sql += " ORDER BY mf.updated_at DESC, mf.id DESC LIMIT ? OFFSET ?"
    params.extend([max(1, min(int(limit), 1000)), max(0, int(offset))])
    return query_all(db_path, sql, params)


def delete_monitored_file(db_path: str | Path, file_id: int) -> bool:
    affected = execute_write(
        db_path, "DELETE FROM Monitored_Files WHERE id = ?", (file_id,)
    )
    return affected > 0


# ---------------------------------------------------------------------------
# File_Baselines CRUD + Member 2 BaselineDatabaseInterface Adapter
# ---------------------------------------------------------------------------


def _row_to_baseline_record(row: Dict[str, Any]) -> BaselineRecord:
    return BaselineRecord(
        baseline_id=row["baseline_id"],
        file_path=row["file_path"],
        file_name=row["file_name"],
        sha256_hash=row["sha256_hash"],
        file_size=int(row["file_size"]),
        version=int(row["version"]),
        is_current=bool(row["is_current"]),
        approved_by=row["approved_by"],
        approved_role=row["approved_role"],
        approved_at=row["approved_at"],
        notes=row.get("notes", ""),
    )


class SQLiteBaselineStore(BaselineDatabaseInterface):
    """
    SQLite implementation of Module 2's BaselineDatabaseInterface.

    Automatically creates/updates the corresponding Monitored_Files row and
    maintains versioned baseline history in File_Baselines.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).resolve(strict=False)

    def save_baseline(self, record: BaselineRecord) -> BaselineRecord:
        canonical = str(Path(record.file_path).resolve(strict=False))
        now = _utc_now_iso()

        with db_session(self.db_path) as conn:
            file_row = conn.execute(
                "SELECT id FROM Monitored_Files WHERE file_path = ?", (canonical,)
            ).fetchone()

            if file_row:
                file_id = int(file_row["id"])
                conn.execute(
                    """
                    UPDATE Monitored_Files
                    SET file_name = ?,
                        file_size = ?,
                        integrity_status = 'verified',
                        current_hash = ?,
                        last_verified_at = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        record.file_name,
                        record.file_size,
                        record.sha256_hash,
                        now,
                        now,
                        file_id,
                    ),
                )
            else:
                dir_id = _find_matching_directory_id(conn, canonical)
                cursor = conn.execute(
                    """
                    INSERT INTO Monitored_Files (
                        directory_id, file_path, file_name, file_size, modified_time,
                        integrity_status, current_hash, last_verified_at, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, 'verified', ?, ?, ?, ?)
                    """,
                    (
                        dir_id,
                        canonical,
                        record.file_name,
                        record.file_size,
                        record.approved_at,
                        record.sha256_hash,
                        now,
                        now,
                        now,
                    ),
                )
                file_id = int(cursor.lastrowid)

            ver_row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS max_ver FROM File_Baselines WHERE file_id = ?",
                (file_id,),
            ).fetchone()
            next_version = int(ver_row["max_ver"]) + 1

            conn.execute(
                "UPDATE File_Baselines SET is_current = 0 WHERE file_id = ? AND is_current = 1",
                (file_id,),
            )

            approver = conn.execute(
                "SELECT id FROM Users WHERE username = ?", (record.approved_by,)
            ).fetchone()
            approved_by_id = int(approver["id"]) if approver else None
            baseline_uuid = record.baseline_id or str(uuid.uuid4())

            conn.execute(
                """
                INSERT INTO File_Baselines (
                    baseline_id, file_id, file_path, file_name, sha256_hash, file_size,
                    version, is_current, approved_by_id, approved_by, approved_role,
                    approved_at, notes
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                """,
                (
                    baseline_uuid,
                    file_id,
                    canonical,
                    record.file_name,
                    record.sha256_hash,
                    record.file_size,
                    next_version,
                    approved_by_id,
                    record.approved_by,
                    record.approved_role,
                    record.approved_at or now,
                    record.notes,
                ),
            )
            saved = conn.execute(
                "SELECT * FROM File_Baselines WHERE baseline_id = ?", (baseline_uuid,)
            ).fetchone()
            return _row_to_baseline_record(dict(saved))

    def get_current_baseline(self, file_path: str) -> Optional[BaselineRecord]:
        canonical = str(Path(file_path).resolve(strict=False))
        row = query_one(
            self.db_path,
            "SELECT * FROM File_Baselines WHERE file_path = ? AND is_current = 1 ORDER BY id DESC LIMIT 1",
            (canonical,),
        )
        return _row_to_baseline_record(row) if row else None

    def get_baseline_history(self, file_path: str) -> List[BaselineRecord]:
        canonical = str(Path(file_path).resolve(strict=False))
        rows = query_all(
            self.db_path,
            "SELECT * FROM File_Baselines WHERE file_path = ? ORDER BY version ASC, id ASC",
            (canonical,),
        )
        return [_row_to_baseline_record(r) for r in rows]

    def list_current_baselines(self) -> List[BaselineRecord]:
        rows = query_all(
            self.db_path,
            "SELECT * FROM File_Baselines WHERE is_current = 1 ORDER BY id DESC",
        )
        return [_row_to_baseline_record(r) for r in rows]


def list_baselines(
    db_path: str | Path,
    current_only: bool = True,
    search: str = "",
    limit: int = 200,
) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM File_Baselines WHERE 1=1"
    params: List[Any] = []
    if current_only:
        sql += " AND is_current = 1"
    if search.strip():
        like = f"%{search.strip()}%"
        sql += " AND (file_name LIKE ? OR file_path LIKE ? OR sha256_hash LIKE ?)"
        params.extend([like, like, like])
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 1000)))
    return query_all(db_path, sql, params)


# ---------------------------------------------------------------------------
# Security_Events CRUD + Integration Helpers for Modules 1 & 2
# ---------------------------------------------------------------------------


def insert_security_event(
    db_path: str | Path,
    event_type: str,
    severity: str,
    file_path: str,
    file_name: Optional[str] = None,
    event_id: Optional[str] = None,
    old_path: Optional[str] = None,
    original_hash: Optional[str] = None,
    current_hash: Optional[str] = None,
    file_size: Optional[int] = None,
    integrity_status: Optional[str] = None,
    change_type: Optional[str] = None,
    details: str = "",
    created_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Insert a Security_Events record using parameterized SQL."""
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Severity must be one of {VALID_SEVERITIES}.")

    now = created_at or _utc_now_iso()
    ev_uuid = event_id or str(uuid.uuid4())
    resolved_name = file_name or Path(file_path).name or file_path

    with db_session(db_path) as conn:
        file_row = conn.execute(
            "SELECT id FROM Monitored_Files WHERE file_path = ?", (file_path,)
        ).fetchone()
        file_id = int(file_row["id"]) if file_row else None

        cursor = conn.execute(
            """
            INSERT INTO Security_Events (
                event_id, event_type, severity, file_id, file_name, file_path,
                old_path, original_hash, current_hash, file_size,
                integrity_status, change_type, details, status, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (
                ev_uuid,
                event_type,
                severity,
                file_id,
                resolved_name,
                file_path,
                old_path,
                original_hash,
                current_hash,
                file_size,
                integrity_status,
                change_type,
                details,
                now,
            ),
        )
        row_id = int(cursor.lastrowid)
        created = conn.execute(
            "SELECT * FROM Security_Events WHERE id = ?", (row_id,)
        ).fetchone()
        return dict(created)


def record_monitoring_event(
    db_path: str | Path, event: FileEvent
) -> Dict[str, Any]:
    """Persist a Module 1 FileEvent into Security_Events (and update Monitored_Files where relevant)."""
    severity_map = {
        EventType.CREATED: "Medium",
        EventType.MODIFIED: "High",
        EventType.DELETED: "Critical",
        EventType.RENAMED: "High",
        EventType.MOVED: "High",
        EventType.ACCESS_ERROR: "Medium",
        EventType.SERVICE_STARTED: "Low",
        EventType.SERVICE_STOPPED: "Medium",
        EventType.SERVICE_INTERRUPTED: "Critical",
    }
    severity = severity_map.get(event.event_type, "Medium")
    details = event.details or f"FileGuard monitor detected '{event.event_type}' on '{event.file_name}'."
    return insert_security_event(
        db_path=db_path,
        event_id=event.event_id,
        event_type=event.event_type,
        severity=severity,
        file_name=event.file_name,
        file_path=event.file_path,
        old_path=event.old_path,
        file_size=event.file_size,
        change_type=event.event_type,
        details=details,
        created_at=event.timestamp,
    )


def record_verification_result(
    db_path: str | Path, result: VerificationResult
) -> Dict[str, Any]:
    """
    Persist a Module 2 VerificationResult into Monitored_Files and emit a
    Security_Events row whenever a violation, missing file, unbaselined creation,
    or access error is detected.
    """
    canonical = str(Path(result.file_path).resolve(strict=False))
    existing = get_monitored_file_by_path(db_path, canonical)

    file_size = existing["file_size"] if existing else 0
    if Path(canonical).exists() and Path(canonical).is_file():
        try:
            file_size = Path(canonical).stat().st_size
        except OSError:
            pass

    updated_file = upsert_monitored_file(
        db_path=db_path,
        file_path=canonical,
        file_size=file_size,
        integrity_status=result.integrity_status,
        current_hash=result.current_hash,
        last_verified_at=result.verification_time,
    )

    if result.integrity_status == IntegrityStatus.VERIFIED:
        return updated_file

    severity_map = {
        IntegrityStatus.VIOLATION: "Critical",
        IntegrityStatus.MISSING: "Critical",
        IntegrityStatus.UNBASELINED: "Medium",
        IntegrityStatus.ACCESS_ERROR: "High",
    }
    event_type_map = {
        IntegrityStatus.VIOLATION: "integrity_violation",
        IntegrityStatus.MISSING: "deleted",
        IntegrityStatus.UNBASELINED: "created",
        IntegrityStatus.ACCESS_ERROR: "access_error",
    }
    return insert_security_event(
        db_path=db_path,
        event_type=event_type_map.get(result.integrity_status, "integrity_violation"),
        severity=severity_map.get(result.integrity_status, "High"),
        file_name=Path(canonical).name,
        file_path=canonical,
        original_hash=result.original_hash,
        current_hash=result.current_hash,
        file_size=file_size if result.integrity_status != IntegrityStatus.MISSING else None,
        integrity_status=result.integrity_status,
        change_type=result.change_type,
        details=result.details or f"Verification status: {result.integrity_status} ({result.change_type}).",
        created_at=result.verification_time,
    )


def list_security_events(
    db_path: str | Path,
    severity: str = "",
    status: str = "",
    event_type: str = "",
    search: str = "",
    limit: int = 100,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    sql = """
        SELECT se.*, u.username AS resolved_by_username
        FROM Security_Events se
        LEFT JOIN Users u ON se.resolved_by = u.id
        WHERE 1=1
    """
    params: List[Any] = []
    if severity.strip():
        sql += " AND se.severity = ?"
        params.append(severity.strip())
    if status.strip():
        sql += " AND se.status = ?"
        params.append(status.strip())
    if event_type.strip():
        sql += " AND se.event_type = ?"
        params.append(event_type.strip())
    if search.strip():
        like = f"%{search.strip()}%"
        sql += " AND (se.file_name LIKE ? OR se.file_path LIKE ? OR se.details LIKE ?)"
        params.extend([like, like, like])

    sql += " ORDER BY se.id DESC LIMIT ? OFFSET ?"
    params.extend([max(1, min(int(limit), 1000)), max(0, int(offset))])
    return query_all(db_path, sql, params)


def get_security_event(db_path: str | Path, event_id: int) -> Optional[Dict[str, Any]]:
    return query_one(
        db_path,
        """
        SELECT se.*, u.username AS resolved_by_username
        FROM Security_Events se
        LEFT JOIN Users u ON se.resolved_by = u.id
        WHERE se.id = ?
        """,
        (event_id,),
    )


def update_security_event_status(
    db_path: str | Path,
    event_id: int,
    new_status: str,
    resolved_by: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    cleaned = new_status.strip().lower()
    if cleaned not in VALID_EVENT_STATUSES:
        raise ValueError(f"Status must be one of {VALID_EVENT_STATUSES}.")
    now = _utc_now_iso() if cleaned in ("acknowledged", "resolved") else None
    resolver = resolved_by if cleaned in ("acknowledged", "resolved") else None
    affected = execute_write(
        db_path,
        "UPDATE Security_Events SET status = ?, resolved_by = ?, resolved_at = ? WHERE id = ?",
        (cleaned, resolver, now, event_id),
    )
    if affected == 0:
        return None
    return get_security_event(db_path, event_id)


def delete_security_event(db_path: str | Path, event_id: int) -> bool:
    affected = execute_write(
        db_path, "DELETE FROM Security_Events WHERE id = ?", (event_id,)
    )
    return affected > 0


# ---------------------------------------------------------------------------
# Application_Settings CRUD
# ---------------------------------------------------------------------------


def get_setting(db_path: str | Path, key: str, default: str = "") -> str:
    row = query_one(
        db_path, "SELECT value FROM Application_Settings WHERE key = ?", (key,)
    )
    return row["value"] if row else default


def get_all_settings(db_path: str | Path) -> Dict[str, Dict[str, Any]]:
    rows = query_all(
        db_path,
        "SELECT key, value, description, updated_by, updated_at FROM Application_Settings ORDER BY key",
    )
    return {r["key"]: r for r in rows}


def set_setting(
    db_path: str | Path,
    key: str,
    value: str,
    description: Optional[str] = None,
    updated_by: Optional[int] = None,
) -> Dict[str, Any]:
    clean_key = key.strip()
    if not clean_key:
        raise ValueError("Setting key cannot be empty.")
    existing = query_one(
        db_path, "SELECT description FROM Application_Settings WHERE key = ?", (clean_key,)
    )
    desc = (
        description
        if description is not None
        else (existing["description"] if existing else "")
    )
    now = _utc_now_iso()
    execute_write(
        db_path,
        """
        INSERT INTO Application_Settings (key, value, description, updated_by, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            description = excluded.description,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at
        """,
        (clean_key, str(value), desc, updated_by, now),
    )
    return query_one(
        db_path, "SELECT * FROM Application_Settings WHERE key = ?", (clean_key,)
    )  # type: ignore[return-value]


def delete_setting(db_path: str | Path, key: str) -> bool:
    affected = execute_write(
        db_path, "DELETE FROM Application_Settings WHERE key = ?", (key.strip(),)
    )
    return affected > 0


# ---------------------------------------------------------------------------
# Integrity & Dashboard Aggregations
# ---------------------------------------------------------------------------


def get_integrity_status_summary(db_path: str | Path) -> Dict[str, Any]:
    """Return aggregated file integrity status counts and active baseline totals."""
    rows = query_all(
        db_path,
        "SELECT integrity_status, COUNT(*) AS cnt FROM Monitored_Files GROUP BY integrity_status",
    )
    counts = {
        IntegrityStatus.VERIFIED: 0,
        IntegrityStatus.VIOLATION: 0,
        IntegrityStatus.MISSING: 0,
        IntegrityStatus.UNBASELINED: 0,
        IntegrityStatus.ACCESS_ERROR: 0,
    }
    for row in rows:
        counts[row["integrity_status"]] = int(row["cnt"])

    total_files = sum(counts.values())
    baseline_row = query_one(
        db_path, "SELECT COUNT(*) AS cnt FROM File_Baselines WHERE is_current = 1"
    )
    active_baselines = int(baseline_row["cnt"]) if baseline_row else 0

    health_status = "healthy"
    if counts[IntegrityStatus.VIOLATION] > 0 or counts[IntegrityStatus.MISSING] > 0:
        health_status = "compromised"
    elif (
        counts[IntegrityStatus.UNBASELINED] > 0
        or counts[IntegrityStatus.ACCESS_ERROR] > 0
    ):
        health_status = "attention_required"

    return {
        "overall_status": health_status,
        "total_monitored_files": total_files,
        "active_baselines": active_baselines,
        "status_counts": counts,
    }


def get_dashboard_statistics(db_path: str | Path) -> Dict[str, Any]:
    """Compute comprehensive dashboard statistics across all FileGuard tables."""
    integrity = get_integrity_status_summary(db_path)

    dir_row = query_one(
        db_path,
        """
        SELECT
            COUNT(*) AS total_dirs,
            SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END) AS active_dirs
        FROM Monitored_Directories
        """,
    )
    total_dirs = int(dir_row["total_dirs"] or 0) if dir_row else 0
    active_dirs = int(dir_row["active_dirs"] or 0) if dir_row else 0

    sev_rows = query_all(
        db_path, "SELECT severity, COUNT(*) AS cnt FROM Security_Events GROUP BY severity"
    )
    severity_counts = {sev: 0 for sev in VALID_SEVERITIES}
    for row in sev_rows:
        severity_counts[row["severity"]] = int(row["cnt"])

    status_rows = query_all(
        db_path, "SELECT status, COUNT(*) AS cnt FROM Security_Events GROUP BY status"
    )
    alert_status_counts = {st: 0 for st in VALID_EVENT_STATUSES}
    for row in status_rows:
        alert_status_counts[row["status"]] = int(row["cnt"])

    user_row = query_one(
        db_path, "SELECT COUNT(*) AS cnt FROM Users WHERE is_active = 1"
    )
    active_users = int(user_row["cnt"]) if user_row else 0

    audit_row = query_one(db_path, "SELECT COUNT(*) AS cnt FROM Audit_Logs")
    total_audit_logs = int(audit_row["cnt"]) if audit_row else 0

    recent_events = list_security_events(db_path, limit=10)

    return {
        "monitored_directories": total_dirs,
        "active_directories": active_dirs,
        "monitored_files": integrity["total_monitored_files"],
        "active_baselines": integrity["active_baselines"],
        "integrity_status": integrity["overall_status"],
        "file_status_counts": integrity["status_counts"],
        "security_events_total": sum(severity_counts.values()),
        "events_by_severity": severity_counts,
        "events_by_status": alert_status_counts,
        "active_users": active_users,
        "audit_logs_total": total_audit_logs,
        "recent_events": recent_events,
    }
