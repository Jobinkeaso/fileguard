"""Cryptographic SHA-256 hash-chaining primitives for tamper-evident Audit_Logs."""

from __future__ import annotations

import hashlib
from typing import Any, Mapping

GENESIS_HASH = "0" * 64


def compute_chain_hash(
    previous_hash: str,
    timestamp: str,
    actor_username: str,
    activity: str,
    target_type: str = "",
    target_id: str = "",
    details: str = "",
    ip_address: str = "",
) -> str:
    """
    Compute the deterministic SHA-256 digest linking an audit record to `previous_hash`.

    Note: Hash chaining makes post-hoc modification or deletion of records detectable;
    however, it does not prevent an administrator with full direct database/filesystem
    access from rewriting the entire chain from the modified row onward unless hashes
    are externally anchored.
    """
    payload = (
        f"{previous_hash}|{timestamp}|{actor_username}|{activity}|"
        f"{target_type}|{target_id}|{details}|{ip_address}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_row_hash(row: Mapping[str, Any]) -> str:
    """Recompute the SHA-256 record hash from an Audit_Logs database row."""
    return compute_chain_hash(
        previous_hash=str(row["prev_hash"]),
        timestamp=str(row["created_at"]),
        actor_username=str(row["actor_username"]),
        activity=str(row["action"]),
        target_type=str(row.get("target_type", "")),
        target_id=str(row.get("target_id", "")),
        details=str(row.get("details", "")),
        ip_address=str(row.get("ip_address", "")),
    )
