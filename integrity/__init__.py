"""FileGuard Module 2: SHA-256 Hashing & File Integrity Verification Engine."""

from __future__ import annotations

import logging

from integrity.baseline_manager import (
    ActorContext,
    AuthorizationError,
    BaselineAlreadyExistsError,
    BaselineDatabaseInterface,
    BaselineManager,
    BaselineRecord,
    CallbackBaselineStore,
    InMemoryBaselineStore,
)
from integrity.hash_engine import (
    DEFAULT_CHUNK_SIZE,
    FileAccessError,
    HashEngine,
    HashingError,
    HashResult,
    MissingFileError,
)
from integrity.integrity_checker import (
    ChangeType,
    IntegrityChecker,
    IntegrityStatus,
    VerificationCallback,
    VerificationResult,
    VerificationSummary,
)
from integrity.verification_scheduler import (
    PathsProvider,
    SchedulerStatus,
    SummaryCallback,
    VerificationScheduler,
)

logging.getLogger(__name__).addHandler(logging.NullHandler())

__all__ = [
    "ActorContext",
    "AuthorizationError",
    "BaselineAlreadyExistsError",
    "BaselineDatabaseInterface",
    "BaselineManager",
    "BaselineRecord",
    "CallbackBaselineStore",
    "ChangeType",
    "DEFAULT_CHUNK_SIZE",
    "FileAccessError",
    "HashEngine",
    "HashResult",
    "HashingError",
    "InMemoryBaselineStore",
    "IntegrityChecker",
    "IntegrityStatus",
    "MissingFileError",
    "PathsProvider",
    "SchedulerStatus",
    "SummaryCallback",
    "VerificationCallback",
    "VerificationResult",
    "VerificationScheduler",
    "VerificationSummary",
]
