"""Audit hash-chain verification to detect log tampering or missing records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from database.db import query_all

from audit.hash_chain import GENESIS_HASH, compute_row_hash

HASH_CHAIN_SECURITY_NOTE = (
    "Hash chaining makes individual record modification, insertion, or deletion "
    "cryptographically detectable. However, it does not prevent an administrator "
    "with full direct database access from rewriting all subsequent rows and "
    "recomputing the entire hash chain unless chain checkpoints are anchored externally."
)


@dataclass(frozen=True)
class ChainVerificationReport:
    """Result of verifying the Audit_Logs SHA-256 hash chain."""

    valid: bool
    total_records: int
    broken_at_id: Optional[int]
    reason: str
    latest_hash: str
    checked_at: str
    security_note: str = HASH_CHAIN_SECURITY_NOTE

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "total_records": self.total_records,
            "broken_at_id": self.broken_at_id,
            "reason": self.reason,
            "latest_hash": self.latest_hash,
            "checked_at": self.checked_at,
            "security_note": self.security_note,
        }


class AuditVerifier:
    """Verifies cryptographic integrity across all rows in Audit_Logs."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path).resolve(strict=False)

    def verify(self) -> ChainVerificationReport:
        """Walk Audit_Logs in ascending ID order and verify links and record hashes."""
        checked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        rows = query_all(self.db_path, "SELECT * FROM Audit_Logs ORDER BY id ASC")
        total = len(rows)

        if total == 0:
            return ChainVerificationReport(
                valid=True,
                total_records=0,
                broken_at_id=None,
                reason="No audit records present.",
                latest_hash=GENESIS_HASH,
                checked_at=checked_at,
            )

        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return ChainVerificationReport(
                    valid=False,
                    total_records=total,
                    broken_at_id=int(row["id"]),
                    reason=(
                        f"Hash chain link broken at log_id={row['id']}: "
                        f"expected prev_hash={expected_prev[:12]}..., "
                        f"found={row['prev_hash'][:12]}..."
                    ),
                    latest_hash=str(rows[-1]["record_hash"]),
                    checked_at=checked_at,
                )

            recomputed = compute_row_hash(row)
            if row["record_hash"] != recomputed:
                return ChainVerificationReport(
                    valid=False,
                    total_records=total,
                    broken_at_id=int(row["id"]),
                    reason=(
                        f"Tampering detected at log_id={row['id']}: "
                        f"stored hash {row['record_hash'][:12]}... != "
                        f"computed {recomputed[:12]}..."
                    ),
                    latest_hash=str(rows[-1]["record_hash"]),
                    checked_at=checked_at,
                )
            expected_prev = str(row["record_hash"])

        return ChainVerificationReport(
            valid=True,
            total_records=total,
            broken_at_id=None,
            reason=f"All {total} audit log records verified intact.",
            latest_hash=str(rows[-1]["record_hash"]),
            checked_at=checked_at,
        )
