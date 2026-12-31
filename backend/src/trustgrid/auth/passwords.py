"""Password hashing (Argon2id) and the password policy.

The policy follows current NIST guidance: a minimum length, a maximum to bound hashing cost, and
no composition rules (long passphrases are better than "P@ssw0rd1").
"""

from functools import cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

MIN_LENGTH = 12
MAX_LENGTH = 128

_hasher = PasswordHasher()


class PasswordPolicyError(ValueError):
    """The password does not meet the policy. The message is safe to show to the user."""


def validate_password_strength(password: str) -> None:
    if len(password) < MIN_LENGTH:
        raise PasswordPolicyError(f"Password must be at least {MIN_LENGTH} characters")
    if len(password) > MAX_LENGTH:
        raise PasswordPolicyError(f"Password must be at most {MAX_LENGTH} characters")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """True only for a matching password. A malformed stored value counts as a mismatch."""
    try:
        return _hasher.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    return _hasher.check_needs_rehash(stored_hash)


@cache
def dummy_hash() -> str:
    """A valid hash nobody knows the password for. Checking against it makes an unknown email
    cost the same time as a wrong password."""
    return _hasher.hash("trustgrid-dummy-password-for-timing")
