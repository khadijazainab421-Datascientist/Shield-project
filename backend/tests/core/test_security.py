"""Password hashing, the password policy, and token helpers (WP0)."""

from __future__ import annotations

import pytest

from app.core.config import Settings
from app.core.errors import ValidationError
from app.core.security import (
    constant_time_equals,
    generate_token,
    hash_password,
    sha256_hex,
    validate_password_policy,
    verify_password,
)


def test_password_hash_is_argon2id_and_verifies(settings: Settings) -> None:
    hashed = hash_password("a-long-enough-passphrase", settings)
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, "a-long-enough-passphrase", settings) is True
    assert verify_password(hashed, "a-different-passphrase", settings) is False
    assert hash_password("same-input", settings) != hash_password("same-input", settings)  # unique salt
    assert verify_password("not-a-valid-hash", "anything", settings) is False


@pytest.mark.parametrize(
    ("password", "fragment"),
    [
        ("short", "at least 12 characters"),
        ("a" * 129, "at most 128 characters"),
        (" " * 18, "only whitespace"),
        (" leading-and-trailing ", "start or end with whitespace"),
        ("password1234", "too common"),
        ("alice-and-her-passphrase", "must not contain your email address"),
    ],
)
def test_password_policy_rejects_weak_passwords(settings: Settings, password: str, fragment: str) -> None:
    with pytest.raises(ValidationError) as info:
        validate_password_policy(password, email="alice@example.com", settings=settings)
    assert fragment in str(info.value)


def test_password_policy_accepts_a_strong_password(settings: Settings) -> None:
    validate_password_policy("a-long-enough-passphrase", email="alice@example.com", settings=settings)


def test_tokens_carry_256_bits_and_never_repeat() -> None:
    tokens = {generate_token() for _ in range(200)}
    assert len(tokens) == 200
    assert all(len(token) >= 43 for token in tokens)  # 32 bytes in base64url without padding


def test_sha256_hex_matches_the_known_vector() -> None:
    assert sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_constant_time_equals() -> None:
    assert constant_time_equals("same", "same") is True
    assert constant_time_equals("same", "different") is False
    assert constant_time_equals("same", "sam") is False
