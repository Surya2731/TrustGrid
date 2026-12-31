"""FND-16: which ID tokens are believed."""

import base64
import hashlib
import hmac
import json
import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from sso_helpers import CLIENT_ID, ISSUER, ec_key, good_claims, jwk, rsa_key
from trustgrid.auth.sso import person_from, role_for
from trustgrid.auth.sso_errors import SsoFailedError
from trustgrid.auth.sso_token import UnknownKeyError, check_id_token, signing_keys
from trustgrid.schemas.user import Role


def check(token: str, *published: dict[str, Any]) -> dict[str, Any]:
    keys = signing_keys({"keys": list(published) or [jwk(rsa_key(), "k1")]})
    return check_id_token(token, keys, issuer=ISSUER, client_id=CLIENT_ID, nonce="the-nonce")


def made(key: Any = None, alg: str = "RS256", kid: str | None = "k1", **changes: Any) -> str:
    headers = {"kid": kid} if kid else None
    return jwt.encode(good_claims(**changes), key or rsa_key(), algorithm=alg, headers=headers)


def by_hand(header: dict[str, Any], claims: dict[str, Any], secret: bytes = b"") -> str:
    """A token no library would make."""

    def part(value: bytes) -> bytes:
        return base64.urlsafe_b64encode(value).rstrip(b"=")

    signed = part(json.dumps(header).encode()) + b"." + part(json.dumps(claims).encode())
    signature = hmac.new(secret, signed, hashlib.sha256).digest() if secret else b""
    return (signed + b"." + part(signature)).decode()


def refused(token: str, *published: dict[str, Any]) -> str:
    with pytest.raises(SsoFailedError) as caught:
        check(token, *published)
    assert token not in str(caught.value)
    return caught.value.reason


# T01 -------------------------------------------------------------------------------------------
def test_fnd_16_t01_a_genuine_token_is_accepted() -> None:
    assert check(made())["sub"] == "person-1"
    assert check(made(ec_key(), "ES256"), jwk(ec_key(), "k1"))["sub"] == "person-1"


def test_fnd_16_t01_a_wrong_signature_is_refused() -> None:
    assert refused(made(rsa_key("someone else"))) == "token_invalid"
    head, _, signature = made().split(".")
    other = made(sub="administrator").split(".")[1]
    assert refused(f"{head}.{other}.{signature}") == "token_invalid"
    assert refused(f"{head}.{other}.") == "token_invalid"


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"iss": "https://evil.example"}, "token_invalid"),
        ({"iss": ISSUER + "/"}, "token_invalid"),
        ({"aud": "another-app"}, "token_invalid"),
        ({"aud": ["another-app", "a-third"]}, "token_invalid"),
        ({"aud": CLIENT_ID.upper()}, "token_invalid"),
        ({"nonce": "another"}, "token_nonce"),
        ({"nonce": ["the-nonce"]}, "token_nonce"),
        ({"nonce": "the-noncé"}, "token_nonce"),
        ({"nonce": "\ud800"}, "token_nonce"),
        ({"exp": lambda: int(time.time()) - 3600}, "token_expired"),
        ({"iat": lambda: int(time.time()) + 3600}, "token_invalid"),
        ({"nbf": lambda: int(time.time()) + 3600}, "token_invalid"),
        ({"exp": "soon"}, "token_invalid"),
        ({"sub": 7}, "token_invalid"),
    ],
)
def test_fnd_16_t01_a_wrong_claim_is_refused(changes: dict[str, Any], reason: str) -> None:
    resolved = {k: v() if callable(v) else v for k, v in changes.items()}
    assert refused(made(**resolved)) == reason


@pytest.mark.parametrize("claim", ["iss", "sub", "aud", "exp", "iat", "nonce"])
def test_fnd_16_t01_a_missing_claim_is_refused(claim: str) -> None:
    assert refused(made(**{claim: None})) == "token_invalid"


# Algorithm and key -----------------------------------------------------------------------------
def test_fnd_16_an_unsigned_token_is_refused() -> None:
    for name in ("none", "None", "NONE", ""):
        assert refused(by_hand({"alg": name, "kid": "k1"}, good_claims())) == "token_algorithm"


def test_fnd_16_hs256_with_the_public_key_is_refused() -> None:
    public = rsa_key().public_key()
    for encoding, form in (
        (serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
        (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
    ):
        forged = by_hand(
            {"alg": "HS256", "kid": "k1"}, good_claims(), public.public_bytes(encoding, form)
        )
        assert refused(forged) == "token_algorithm"


@pytest.mark.parametrize("algorithm", ["RS384", "RS512", "PS256"])
def test_fnd_16_other_algorithms_are_refused(algorithm: str) -> None:
    assert refused(made(alg=algorithm)) == "token_algorithm"


def test_fnd_16_the_kind_of_key_decides_the_algorithm() -> None:
    assert refused(made(ec_key(), "ES256")) == "token_algorithm"  # k1 is an RSA key


def test_fnd_16_a_key_inside_the_token_is_not_used() -> None:
    mine = rsa_key("someone else")
    for extra in ({"jwk": jwk(mine, "k1")}, {"jku": "https://evil.example/keys"}):
        forged = jwt.encode(good_claims(), mine, algorithm="RS256", headers={"kid": "k1", **extra})
        assert refused(forged) == "token_invalid"


def test_fnd_16_a_header_we_must_understand_is_refused() -> None:
    token = jwt.encode(
        good_claims(), rsa_key(), algorithm="RS256", headers={"kid": "k1", "crit": ["exp"]}
    )
    assert refused(token) in {"token_header", "token_invalid"}


def test_fnd_16_an_unknown_key_id_is_not_guessed() -> None:
    with pytest.raises(UnknownKeyError):
        check(made(kid="k9"))


def test_fnd_16_without_a_key_id_there_must_be_no_choice() -> None:
    token = made(kid=None)
    assert check(token)["sub"] == "person-1"
    two = (jwk(rsa_key(), "k1"), jwk(rsa_key("someone else"), "k2"))
    assert refused(token, *two) == "token_key"


@pytest.mark.parametrize("junk", ["", "a.b.c", "....", "x" * 5000, "é.é.é", "e30.e30.e30"])
def test_fnd_16_junk_is_refused(junk: str) -> None:
    with pytest.raises(SsoFailedError):
        check(junk)


def test_fnd_16_only_usable_keys_are_taken() -> None:
    good = jwk(rsa_key(), "k1")
    unusable: list[Any] = [
        None,
        "text",
        {},
        {"kty": "oct", "k": "c2VjcmV0", "kid": "a"},
        {"kty": "RSA", "kid": "b"},
        {"kty": "RSA", "n": 5, "e": [], "kid": "c"},
        {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "kid": "d"},
        good | {"use": "enc"},
        good | {"alg": "HS256"},
        good | {"alg": "PS256"},
        good | {"kid": 5},
        jwk(rsa_key("short", 1024), "e"),
        jwk(ec.generate_private_key(ec.SECP384R1()), "f"),
    ]
    assert [key.kid for key in signing_keys({"keys": [*unusable, good]})] == ["k1"]
    for document in ({}, {"keys": None}, {"keys": {"kid": "k1"}}, {"keys": "k1"}):
        assert signing_keys(document) == []


# Whom it was made for --------------------------------------------------------------------------
def test_fnd_16_a_token_for_several_parties_must_name_us() -> None:
    both = [CLIENT_ID, "another-app"]
    assert refused(made(aud=both)) == "token_party"
    assert refused(made(aud=both, azp="another-app")) == "token_party"
    assert refused(made(azp="another-app")) == "token_party"
    assert check(made(aud=both, azp=CLIENT_ID))["azp"] == CLIENT_ID
    assert check(made(aud=[CLIENT_ID]))["aud"] == [CLIENT_ID]


# Reading the claims ----------------------------------------------------------------------------
def person(**changes: Any) -> Any:
    return person_from(good_claims(**changes), ISSUER, "groups")


def test_fnd_16_a_person_is_issuer_and_subject() -> None:
    assert person().subject == f"{ISSUER} person-1"
    for bad in ("", "a\nb", "x" * 256):
        with pytest.raises(SsoFailedError):
            person(sub=bad)
    with pytest.raises(SsoFailedError):
        person_from(good_claims(), "https://" + "a" * 600, "groups")


def test_fnd_16_an_address_that_only_looks_like_another_is_not_used() -> None:
    assert person(email=" Kim@Corp.example").email == "kim@corp.example"
    # the Kelvin sign becomes a plain k in lower case
    for bad in ("\u212aim@corp.example", "nobody", "a\x00b@corp.example", 5, ["a@b"], None):
        assert person(email=bad).email is None


def test_fnd_16_only_true_means_verified() -> None:
    assert person(email_verified=True).email_verified is True
    assert person(email_verified=None).email_verified is None
    for not_true in ("true", 1, False, "yes"):
        assert person(email_verified=not_true).email_verified is False


def test_fnd_16_groups_and_ways_of_any_shape() -> None:
    assert person(groups="SOC").groups == {"SOC"}
    assert person(groups=["SOC", 5, None, {"a": 1}]).groups == {"SOC"}
    for nothing in ({"SOC": True}, 5, True, None):
        assert person(groups=nothing).groups == frozenset()
    assert person(amr=["pwd", "mfa"]).mfa is True
    for no in ("mfa", ["pwd"], {"mfa": True}, None, ["MFA"]):
        assert person(amr=no).mfa is False
    assert person(groups=None, _claim_names={"groups": "src1"}).groups_left_out is True


def test_fnd_16_the_highest_role_wins() -> None:
    roles = {"A": "admin", "B": "analyst", "C": "auditor", "D": "viewer"}
    assert role_for(frozenset("DCBA"), roles) is Role.ADMIN
    assert role_for(frozenset("DCB"), roles) is Role.ANALYST
    assert role_for(frozenset("DC"), roles) is Role.AUDITOR
    assert role_for(frozenset("D"), roles) is Role.VIEWER
    assert role_for(frozenset({"a", "E"}), roles) is None  # names are compared exactly
    assert role_for(frozenset(), roles) is None
    assert role_for(frozenset("A"), {}) is None
