"""Short-lived signed access tokens (HS256 JWT).

The algorithm is pinned on decode, and every claim we rely on is required, so unsigned or
re-signed tokens and tokens with missing claims are refused.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt

ISSUER = "trustgrid"
ALGORITHM = "HS256"
_REQUIRED = ["exp", "iat", "iss", "sub", "sid", "jti"]


class InvalidAccessTokenError(Exception):
    """The token is malformed, unsigned, wrongly signed, expired or missing a claim."""


@dataclass(frozen=True)
class AccessClaims:
    user_id: str
    session_id: str
    issued_at: datetime
    expires_at: datetime
    provider_mfa: bool = False  # the identity provider asked for a second factor (FND-16)


def issue_access_token(
    *,
    secret: str,
    user_id: str,
    session_id: str,
    minutes: int,
    now: datetime,
    provider_mfa: bool = False,
    not_after: datetime | None = None,
) -> str:
    """`not_after` is the end of the session, which the token never outlives."""
    expires_at = now + timedelta(minutes=minutes)
    claims: dict[str, object] = {
        "iss": ISSUER,
        "sub": user_id,
        "sid": session_id,
        "jti": str(uuid4()),
        "iat": now,
        "exp": expires_at if not_after is None else min(expires_at, not_after),
    }
    if provider_mfa:
        claims["pmfa"] = True
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def decode_access_token(token: str, secret: str) -> AccessClaims:
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            options={"require": _REQUIRED},
        )
    except jwt.PyJWTError:
        raise InvalidAccessTokenError from None
    return AccessClaims(
        user_id=str(claims["sub"]),
        session_id=str(claims["sid"]),
        issued_at=datetime.fromtimestamp(claims["iat"], UTC),
        expires_at=datetime.fromtimestamp(claims["exp"], UTC),
        provider_mfa=claims.get("pmfa") is True,
    )


_CHALLENGE_REQUIRED = ["exp", "iat", "iss", "sub", "jti", "purpose", "waiting"]
_CHALLENGE_PURPOSE = "mfa"


def issue_challenge_token(
    *, secret: str, user_id: str, session_id: str, minutes: int, now: datetime
) -> str:
    """Proof that the first step was passed, good for the second step only. `session_id` is the
    session that waits for it. It is not in the claim an access token has, and the purpose is
    different, so this is refused as an access token."""
    claims = {
        "iss": ISSUER,
        "sub": user_id,
        "jti": str(uuid4()),
        "purpose": _CHALLENGE_PURPOSE,
        "waiting": session_id,
        "iat": now,
        "exp": now + timedelta(minutes=minutes),
    }
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def decode_challenge_token(token: str, secret: str) -> tuple[str, str]:
    """The user id the challenge was issued to, and the session that waits; raises
    InvalidAccessTokenError if it is not a genuine, unexpired challenge."""
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            options={"require": _CHALLENGE_REQUIRED},
        )
    except jwt.PyJWTError:
        raise InvalidAccessTokenError from None
    if claims.get("purpose") != _CHALLENGE_PURPOSE:
        raise InvalidAccessTokenError
    return str(claims["sub"]), str(claims["waiting"])
