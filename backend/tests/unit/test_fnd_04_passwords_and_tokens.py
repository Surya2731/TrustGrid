"""FND-04: password hashing and access tokens (the building blocks, tested without HTTP)."""

from datetime import UTC, datetime, timedelta

import jwt
import pytest
from argon2 import PasswordHasher, Type
from freezegun import freeze_time

from trustgrid.auth.passwords import (
    PasswordPolicyError,
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_password,
)
from trustgrid.auth.tokens import (
    InvalidAccessTokenError,
    decode_access_token,
    issue_access_token,
)

SECRET = "unit-test-secret-0123456789-abcdefghij"  # noqa: S105
PASSWORD = "correct horse battery staple"  # noqa: S105


def test_fnd_04_the_product_hashes_at_no_less_than_the_owasp_minimum(
    request: pytest.FixtureRequest,
) -> None:
    root = next(
        p for p in request.config.pluginmanager.get_plugins() if hasattr(p, "PRODUCT_HASHER")
    )
    hasher: PasswordHasher = root.PRODUCT_HASHER
    assert hasher.type is Type.ID
    assert hasher.memory_cost >= 19 * 1024  # KiB
    assert hasher.time_cost >= 2


def test_fnd_04_passwords_are_hashed_with_argon2_and_salted() -> None:
    first = hash_password(PASSWORD)
    second = hash_password(PASSWORD)

    assert first.startswith("$argon2id$")
    assert PASSWORD not in first
    assert first != second  # a random salt per hash
    assert verify_password(first, PASSWORD)
    assert not verify_password(first, PASSWORD + "x")


@pytest.mark.parametrize("stored", ["", "plaintext-password", "$argon2id$broken", "$2b$12$abc"])
def test_fnd_04_verify_never_raises_for_bad_stored_values(stored: str) -> None:
    assert verify_password(stored, PASSWORD) is False


def test_fnd_04_outdated_hash_parameters_are_detected() -> None:
    weak = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(PASSWORD)

    assert needs_rehash(weak)
    assert not needs_rehash(hash_password(PASSWORD))


@pytest.mark.parametrize("password", ["", "short", "a" * 11])
def test_fnd_04_short_passwords_are_refused(password: str) -> None:
    with pytest.raises(PasswordPolicyError, match="at least 12"):
        validate_password_strength(password)


def test_fnd_04_overlong_passwords_are_refused() -> None:
    with pytest.raises(PasswordPolicyError, match="at most 128"):
        validate_password_strength("a" * 129)


def test_fnd_04_long_passphrases_with_spaces_are_accepted() -> None:
    validate_password_strength("a" * 128)
    validate_password_strength("correct horse battery staple")


def test_fnd_04_access_token_round_trips_and_is_short_lived() -> None:
    with freeze_time("2026-03-04T10:00:00Z"):
        token = issue_access_token(
            secret=SECRET, user_id="u-1", session_id="s-1", minutes=15, now=datetime.now(UTC)
        )
        claims = decode_access_token(token, SECRET)

    assert claims.user_id == "u-1"
    assert claims.session_id == "s-1"
    assert claims.expires_at - claims.issued_at == timedelta(minutes=15)


def test_fnd_04_expired_access_token_is_refused() -> None:
    with freeze_time("2026-03-04T10:00:00Z"):
        token = issue_access_token(
            secret=SECRET, user_id="u-1", session_id="s-1", minutes=15, now=datetime.now(UTC)
        )
    with freeze_time("2026-03-04T10:15:01Z"), pytest.raises(InvalidAccessTokenError):
        decode_access_token(token, SECRET)


def test_fnd_04_token_signed_with_another_secret_is_refused() -> None:
    token = issue_access_token(
        secret="a-different-secret-0123456789-abcdefgh",  # noqa: S106
        user_id="u-1",
        session_id="s-1",
        minutes=15,
        now=datetime.now(UTC),
    )

    with pytest.raises(InvalidAccessTokenError):
        decode_access_token(token, SECRET)


def test_fnd_04_unsigned_token_is_refused() -> None:
    now = datetime.now(UTC)
    claims = {
        "iss": "trustgrid",
        "sub": "u-1",
        "sid": "s-1",
        "jti": "j-1",
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    unsigned = jwt.encode(claims, key="", algorithm="none")

    with pytest.raises(InvalidAccessTokenError):
        decode_access_token(unsigned, SECRET)


@pytest.mark.parametrize("missing", ["sub", "sid", "jti", "exp", "iat", "iss"])
def test_fnd_04_token_missing_a_required_claim_is_refused(missing: str) -> None:
    now = datetime.now(UTC)
    claims = {
        "iss": "trustgrid",
        "sub": "u-1",
        "sid": "s-1",
        "jti": "j-1",
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    del claims[missing]
    token = jwt.encode(claims, SECRET, algorithm="HS256")

    with pytest.raises(InvalidAccessTokenError):
        decode_access_token(token, SECRET)


@pytest.mark.parametrize("garbage", ["", "not-a-token", "a.b.c", "Bearer abc"])
def test_fnd_04_garbage_is_refused(garbage: str) -> None:
    with pytest.raises(InvalidAccessTokenError):
        decode_access_token(garbage, SECRET)
