"""Password hashing, password policy, and token helpers."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import Settings
from app.core.errors import ValidationError

# A short list of passwords that meet the length rule but are trivially guessed.
# This is not a replacement for a breached-password corpus; it only rejects the
# most common choices.
COMMON_PASSWORDS = frozenset(
    {
        "password1234",
        "password12345",
        "password!234",
        "123456789012",
        "1234567890123",
        "1234567890ab",
        "qwertyuiop12",
        "qwerty123456",
        "letmein12345",
        "welcome12345",
        "admin1234567",
        "iloveyou1234",
        "football1234",
        "baseball1234",
        "trustno12345",
        "sunshine1234",
        "princess1234",
        "dragon123456",
        "monkey123456",
        "shadow123456",
        "master123456",
        "michael12345",
        "jennifer1234",
        "abcdefghijkl",
        "abcd1234abcd",
        "qwertyuiopas",
        "asdfghjkl123",
        "zxcvbnm12345",
        "p@ssw0rd1234",
        "passw0rd1234",
        "cybershield1",
    }
)


def build_password_hasher(settings: Settings) -> PasswordHasher:
    return PasswordHasher(
        time_cost=settings.ARGON2_TIME_COST,
        memory_cost=settings.ARGON2_MEMORY_COST,
        parallelism=settings.ARGON2_PARALLELISM,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )


def hash_password(password: str, settings: Settings) -> str:
    return build_password_hasher(settings).hash(password)


def verify_password(password_hash: str, password: str, settings: Settings) -> bool:
    """Verify a password; a malformed stored hash counts as a failure."""
    try:
        return bool(build_password_hasher(settings).verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def validate_password_policy(password: str, *, email: str, settings: Settings) -> None:
    """Raise ValidationError when the password does not meet the policy."""
    minimum = settings.PASSWORD_MIN_LENGTH
    if len(password) < minimum:
        raise ValidationError(f"Password must be at least {minimum} characters long.")
    if len(password) > 128:
        raise ValidationError("Password must be at most 128 characters long.")
    if password.strip() == "":
        raise ValidationError("Password must not be only whitespace.")
    if password != password.strip():
        raise ValidationError("Password must not start or end with whitespace.")
    if password.lower() in COMMON_PASSWORDS:
        raise ValidationError("This password is too common. Choose a longer, less predictable one.")
    local_part = email.split("@", 1)[0].lower()
    if local_part and len(local_part) >= 3 and local_part in password.lower():
        raise ValidationError("Password must not contain your email address.")


def generate_token() -> str:
    """256 bits of randomness from the operating system's CSPRNG."""
    return secrets.token_urlsafe(32)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
