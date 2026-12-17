"""FileGuard Module 5: Tamper-Evident Hash-Chained Audit Logging."""

from __future__ import annotations

from audit.audit_logger import AuditLogger, AuditRecord
from audit.audit_verifier import (
    HASH_CHAIN_SECURITY_NOTE,
    AuditVerifier,
    ChainVerificationReport,
)
from audit.hash_chain import GENESIS_HASH, compute_chain_hash, compute_row_hash

__all__ = [
    "AuditLogger",
    "AuditRecord",
    "AuditVerifier",
    "ChainVerificationReport",
    "GENESIS_HASH",
    "HASH_CHAIN_SECURITY_NOTE",
    "compute_chain_hash",
    "compute_row_hash",
]
