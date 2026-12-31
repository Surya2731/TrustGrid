"""A stand-in for an OpenID Connect provider (FND-16). It answers in memory and signs with keys made
here, so no test ever contacts a real one."""

import base64
import hashlib
import json
import time
from collections.abc import Callable
from datetime import UTC, datetime
from functools import cache
from typing import Any
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from helpers import make_app
from trustgrid.auth.service import AuthService
from trustgrid.auth.sso import SsoSignIn
from trustgrid.collect.http import HttpRequest, HttpResponse
from trustgrid.db.auth_repository import UserMfaRepository, UserRepository
from trustgrid.db.session import session_scope

ISSUER = "https://login.idp.example/tenant"
CLIENT_ID = "trustgrid-client"
CLIENT_SECRET = "made-up:client secret/for tests"  # noqa: S105
SSO = "/api/v1/auth/sso"
SSO_SETTINGS: dict[str, Any] = {
    "allow_external_calls": True,
    "sso_issuer": ISSUER,
    "sso_client_id": CLIENT_ID,
    "sso_client_secret": CLIENT_SECRET,
    "sso_role_map": "TG Admins=admin,SOC=analyst,Audit=auditor,Everyone=viewer",
}


@cache
def rsa_key(name: str = "first", bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


@cache
def ec_key(name: str = "first") -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def jwk(key: Any, kid: str | None, **extra: Any) -> dict[str, Any]:
    algorithm = RSAAlgorithm if isinstance(key, rsa.RSAPrivateKey) else ECAlgorithm
    found: dict[str, Any] = algorithm.to_jwk(key.public_key(), as_dict=True)
    return {**found, **({"kid": kid} if kid else {}), "use": "sig", **extra}


def good_claims(**changes: Any) -> dict[str, Any]:
    """Claims of a token that passes. A change to None leaves that claim out."""
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "person-1",
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "nonce": "the-nonce",
        "email": "kim@corp.example",
        "email_verified": True,
        "groups": ["SOC"],
    } | changes
    return {name: value for name, value in claims.items() if value is not None}


class FakeProvider:
    """Answers like a provider. Set `claims` to change what the next ID token says."""

    def __init__(self) -> None:
        self.requests: list[HttpRequest] = []
        self.public_only: dict[str, bool] = {}
        self.key: Any = rsa_key()
        self.kid: str | None = "k1"
        self.algorithm = "RS256"
        self.claims: dict[str, Any] = {}
        self.document: dict[str, Any] = {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/keys",
        }
        self.published: list[Any] | None = None  # None: the key it signs with
        self.instead: dict[str, Callable[[], HttpResponse]] = {}  # by last part of the path
        self.codes: dict[str, dict[str, str]] = {}  # code -> what the browser brought
        self.token = ""

    def __call__(self, request: HttpRequest, public_only: bool) -> HttpResponse:
        self.requests.append(request)
        what = urlsplit(request.url).path.rsplit("/", 1)[-1]
        self.public_only[what] = public_only
        if what in self.instead:
            return self.instead[what]()
        if what == "openid-configuration":
            return answer(self.document)
        if what == "keys":
            keys = [jwk(self.key, self.kid)] if self.published is None else self.published
            return answer({"keys": keys})
        return self._exchange(request)

    def asked(self, what: str) -> int:
        return sum(urlsplit(r.url).path.endswith("/" + what) for r in self.requests)

    def approve(self, address: str) -> tuple[str, str]:
        """What happens in the browser: the person signs in, and comes back with a code."""
        query = {k: v[0] for k, v in parse_qs(urlsplit(address).query).items()}
        code = f"code-{len(self.codes)}-secret"
        self.codes[code] = query
        return code, query["state"]

    def _exchange(self, request: HttpRequest) -> HttpResponse:
        form = {k: v[0] for k, v in parse_qs((request.body or b"").decode()).items()}
        asked = self.codes.pop(form["code"], None)  # good for one use
        if asked is None:
            return answer({"error": "invalid_grant", "error_description": form["code"]}, 400)
        digest = hashlib.sha256(form["code_verifier"].encode()).digest()
        assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == asked["code_challenge"]
        assert form["redirect_uri"] == asked["redirect_uri"]
        claims = good_claims(**({"nonce": asked["nonce"]} | self.claims))
        headers = {"kid": self.kid} if self.kid else None
        self.token = jwt.encode(claims, self.key, algorithm=self.algorithm, headers=headers)
        return answer({"id_token": self.token, "access_token": "provider-access-token"})


def answer(body: Any, status: int = 200) -> HttpResponse:
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    return HttpResponse(status, {}, data)


def sso_app(provider: FakeProvider, **settings: Any) -> FastAPI:
    app = make_app(**(SSO_SETTINGS | settings))
    app.state.sso = SsoSignIn(app.state.settings, provider)
    return app


def begin(client: TestClient) -> str:
    """Press the button. Returns the provider's address; the client keeps the cookie."""
    started = client.get(f"{SSO}/login", follow_redirects=False)
    assert started.status_code == 302, started.text
    return started.headers["location"]


def sign_in(client: TestClient, provider: FakeProvider, **claims: Any) -> Any:
    provider.claims = claims
    code, state = provider.approve(begin(client))
    return client.get(f"{SSO}/callback", params={"code": code, "state": state})


def turn_on_mfa(app: FastAPI, email: str) -> list[str]:
    """Give an account a second factor. Returns its recovery codes, each good for one sign-in."""
    with session_scope(app.state.session_factory) as session:
        user = UserRepository(session).get_by_email(email)
        assert user is not None
        codes = AuthService(session, app.state.settings).mfa.setup(user).recovery_codes
        assert UserMfaRepository(session).activate(user.id, 1, datetime.now(UTC))
    return codes
