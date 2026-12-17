"""Secure password hashing, verification, and strength policy enforcement."""

from __future__ import annotations

import re
from werkzeug.security import check_password_hash, generate_password_hash

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128


class PasswordValidationError(ValueError):
    """Raised when a supplied password violates FileGuard security policy."""


def validate_password_strength(password: str) -> str:
    """
    Validate password strength before hashing.

    Policy:
    - Non-empty string, no null bytes, length between 8 and 128 characters.
    - Not entirely whitespace.
    - Must include at least 3 of 4 character categories:
      uppercase, lowercase, digit, special character.
    """
    if not isinstance(password, str) or not password:
        raise PasswordValidationError("Password must be a non-empty string.")
    if "\x00" in password:
        raise PasswordValidationError("Password must not contain null bytes.")
    if not password.strip():
        raise PasswordValidationError("Password cannot be whitespace only.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordValidationError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordValidationError(
            f"Password must not exceed {MAX_PASSWORD_LENGTH} characters."
        )

    categories = sum(
        [
            bool(re.search(r"[A-Z]", password)),
            bool(re.search(r"[a-z]", password)),
            bool(re.search(r"\d", password)),
            bool(re.search(r"[^A-Za-z0-9\s]", password)),
        ]
    )
    if categories < 3:
        raise PasswordValidationError(
            "Password must include at least 3 of: uppercase letter, lowercase letter, digit, or special symbol."
        )
    return password


def hash_password(password: str, enforce_policy: bool = True) -> str:
    """Generate a salted cryptographic password hash (never stores plaintext)."""
    if enforce_policy:
        validate_password_strength(password)
    return generate_password_hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext candidate password against a stored password hash."""
    if not password or not password_hash or not isinstance(password, str):
        return False
    try:
        return bool(check_password_hash(password_hash, password))
    except ValueError:
        return False
