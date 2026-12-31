"""FND-13: the one-time-code, secret-box and recovery-code building blocks."""

import base64

import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from helpers import make_settings
from trustgrid.auth.recovery import generate_recovery_codes, normalize_recovery_code
from trustgrid.auth.secret_box import SecretBox, box_from_settings
from trustgrid.auth.totp import (
    STEP_SECONDS,
    code_at,
    new_secret,
    provisioning_uri,
    step_of,
    verify_code,
)
from trustgrid.schemas.user import Role

# RFC 6238, appendix B: the SHA-1 secret is the ASCII string 12345678901234567890.
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


@pytest.mark.parametrize(
    ("unix_time", "expected"),
    [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (2000000000, "279037")],
)
def test_fnd_13_totp_matches_the_rfc_6238_vectors(unix_time: int, expected: str) -> None:
    assert code_at(RFC_SECRET, unix_time // STEP_SECONDS) == expected


def test_fnd_13_a_code_is_accepted_one_step_either_side_and_no_further() -> None:
    step = 50_000_000
    secret = new_secret()
    for offset in (-1, 0, 1):
        assert verify_code(secret, code_at(secret, step + offset), step, last_step=None) is not None
    for offset in (-2, 2):
        assert verify_code(secret, code_at(secret, step + offset), step, last_step=None) is None


def test_fnd_13_a_step_that_was_used_cannot_be_used_again() -> None:
    step = 50_000_000
    secret = new_secret()
    code = code_at(secret, step)
    used = verify_code(secret, code, step, last_step=None)
    assert used == step
    assert verify_code(secret, code, step, last_step=used) is None
    assert verify_code(secret, code_at(secret, step - 1), step, last_step=used) is None
    assert verify_code(secret, code_at(secret, step + 1), step, last_step=used) == step + 1


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", "12 456", "١٢٣٤٥٦", "12345\n"])
def test_fnd_13_anything_that_is_not_six_digits_is_refused(bad: str) -> None:
    secret = new_secret()
    assert verify_code(secret, bad, 50_000_000, last_step=None) is None


def test_fnd_13_secrets_are_random_base32_of_at_least_160_bits() -> None:
    a, b = new_secret(), new_secret()
    assert a != b
    assert len(base64.b32decode(a)) >= 20


def test_fnd_13_the_provisioning_uri_names_the_issuer_and_account() -> None:
    uri = provisioning_uri("JBSWY3DPEHPK3PXP", issuer="TRUSTGRID", account="a b@example.com")
    assert uri.startswith("otpauth://totp/TRUSTGRID:a%20b%40example.com?")
    assert "secret=JBSWY3DPEHPK3PXP" in uri
    assert "issuer=TRUSTGRID" in uri
    assert step_of(59) == 1


def test_fnd_13_the_box_round_trips_and_hides_the_text() -> None:
    box = SecretBox(Fernet.generate_key())
    sealed = box.seal("JBSWY3DPEHPK3PXP")
    assert "JBSWY3DPEHPK3PXP" not in sealed
    assert box.open(sealed) == "JBSWY3DPEHPK3PXP"
    assert box.seal("JBSWY3DPEHPK3PXP") != sealed  # a fresh nonce each time


def test_fnd_13_a_wrong_key_or_a_tampered_value_does_not_open() -> None:
    sealed = SecretBox(Fernet.generate_key()).seal("secret")
    assert SecretBox(Fernet.generate_key()).open(sealed) is None
    box = SecretBox(Fernet.generate_key())
    good = box.seal("secret")
    assert box.open(good[:-4] + "AAAA") is None
    assert box.open("not a token") is None


def test_fnd_13_the_key_comes_from_configuration() -> None:
    key = Fernet.generate_key().decode()
    sealed = box_from_settings(make_settings(mfa_encryption_key=key)).seal("x")
    assert box_from_settings(make_settings(mfa_encryption_key=key)).open(sealed) == "x"
    assert box_from_settings(make_settings()).open(sealed) is None  # another key


def test_fnd_13_without_a_key_dev_derives_one_but_production_refuses_to_start() -> None:
    assert box_from_settings(make_settings(env="dev")).seal("x")
    with pytest.raises(ValidationError, match="mfa_encryption_key"):
        make_settings(env="prod")


def test_fnd_13_a_bad_key_is_refused_at_start() -> None:
    with pytest.raises(ValidationError, match="mfa_encryption_key"):
        make_settings(mfa_encryption_key="short")


def test_fnd_13_mfa_is_required_for_admins_in_production_by_default_and_never_in_tests() -> None:
    key = Fernet.generate_key().decode()
    assert make_settings(env="prod", mfa_encryption_key=key).mfa_required_roles == {
        Role.ADMIN,
        Role.ENTERPRISE,
    }
    assert make_settings(env="dev").mfa_required_roles == frozenset()
    assert make_settings(env="test").mfa_required_roles == frozenset()
    chosen = make_settings(require_mfa_for="admin, Analyst")
    assert chosen.mfa_required_roles == {Role.ADMIN, Role.ANALYST}
    assert (
        make_settings(env="prod", mfa_encryption_key=key, require_mfa_for="").mfa_required_roles
        == frozenset()
    )
    with pytest.raises(ValidationError, match="require_mfa_for"):
        make_settings(require_mfa_for="admin,root")


def test_fnd_13_recovery_codes_are_many_distinct_and_easy_to_type() -> None:
    codes = generate_recovery_codes()
    assert len(codes) == 8
    assert len(set(codes)) == 8
    assert all(len(c) == 11 and c[5] == "-" for c in codes)
    assert normalize_recovery_code(" ABCDE-12345 ") == "abcde-12345"
    assert normalize_recovery_code("abcde12345") == "abcde-12345"
    assert normalize_recovery_code("short") is None
    assert normalize_recovery_code("abcde-1234!") is None
