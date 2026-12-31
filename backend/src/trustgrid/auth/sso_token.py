"""Checking an ID token (FND-16, OpenID Connect Core 3.1.3.7).

The provider's published keys decide how a signature is checked: an RSA key means RS256, a P-256 key
means ES256, and nothing else is accepted. What the token says about its own algorithm or key can
only make it fail, so `none`, HS256 with a public key as the secret, and a key carried inside the
token all get nowhere.
"""

import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from trustgrid.auth.sso_errors import SsoFailedError

LEEWAY_SECONDS = 60  # two clocks are never quite the same
MAX_KEYS = 50
MIN_RSA_BITS, MAX_RSA_BITS = 2048, 8192
_REQUIRED = ["iss", "sub", "aud", "exp", "iat", "nonce"]


class UnknownKeyError(Exception):
    """Signed with a key that is not in the set we hold: the provider may have a new one."""


@dataclass(frozen=True)
class SigningKey:
    kid: str | None
    algorithm: str
    key: RSAPublicKey | EllipticCurvePublicKey


def _signing_key(entry: Mapping[str, Any]) -> SigningKey | None:
    if entry.get("use", "sig") != "sig":
        return None
    kid = entry.get("kid")
    if kid is not None and not isinstance(kid, str):
        return None
    key: object
    if entry.get("kty") == "RSA":
        algorithm = "RS256"
        key = RSAAlgorithm.from_jwk(dict(entry))
        if not isinstance(key, RSAPublicKey) or not MIN_RSA_BITS <= key.key_size <= MAX_RSA_BITS:
            return None
    elif entry.get("kty") == "EC":
        algorithm = "ES256"
        key = ECAlgorithm.from_jwk(dict(entry))
        if not isinstance(key, EllipticCurvePublicKey) or not isinstance(key.curve, SECP256R1):
            return None
    else:
        return None
    if entry.get("alg", algorithm) != algorithm:
        return None
    return SigningKey(kid, algorithm, key)


def signing_keys(document: Mapping[str, Any]) -> list[SigningKey]:
    """The usable keys of a published key set. One that is broken or of another kind is skipped."""
    entries = document.get("keys")
    keys: list[SigningKey] = []
    for entry in entries[:MAX_KEYS] if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        try:
            found = _signing_key(entry)
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, UnsupportedAlgorithm):
            continue
        if found is not None:
            keys.append(found)
    return keys


def _key_for(header: Mapping[str, Any], keys: list[SigningKey]) -> SigningKey:
    algorithm, kid = header.get("alg"), header.get("kid")
    if algorithm not in ("RS256", "ES256"):
        raise SsoFailedError("token_algorithm")
    if "crit" in header:  # it names something that must be understood, and we do not
        raise SsoFailedError("token_header")
    if kid is None:  # allowed only while there is no choice
        if len(keys) != 1:
            raise SsoFailedError("token_key")
        found = keys[0]
    else:
        matching = [key for key in keys if key.kid == kid]
        if not matching:
            raise UnknownKeyError
        found = matching[0]
    if found.algorithm != algorithm:
        raise SsoFailedError("token_algorithm")
    return found


def check_id_token(
    token: str, keys: list[SigningKey], *, issuer: str, client_id: str, nonce: str
) -> dict[str, Any]:
    """The claims of a genuine token, made for us and for this very sign-in. Anything else is an
    SsoFailedError, or an UnknownKeyError if newer keys might settle it."""
    try:
        found = _key_for(jwt.get_unverified_header(token), keys)
        claims = jwt.decode(
            token,
            found.key,
            algorithms=[found.algorithm],
            audience=client_id,
            issuer=issuer,
            leeway=LEEWAY_SECONDS,
            options={"require": _REQUIRED},
        )
    except jwt.ExpiredSignatureError:
        raise SsoFailedError("token_expired") from None
    except (jwt.PyJWTError, ValueError, TypeError, OverflowError, RecursionError):
        raise SsoFailedError("token_invalid") from None
    # Made for several parties, it must say that we are the one it was given to.
    audience, party = claims["aud"], claims.get("azp")
    if (isinstance(audience, list) and len(audience) > 1 and party is None) or (
        party is not None and party != client_id
    ):
        raise SsoFailedError("token_party")
    given = claims["nonce"]
    # Ours is plain ASCII. JSON can hold text that cannot even be encoded, so that comes first.
    if (
        not isinstance(given, str)
        or not given.isascii()
        or not hmac.compare_digest(given.encode(), nonce.encode())
    ):
        raise SsoFailedError("token_nonce")
    return claims
