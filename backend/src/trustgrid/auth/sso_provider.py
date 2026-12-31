"""Talking to the identity provider (FND-16): its discovery document, its keys, and swapping a code
for an ID token.

Everything starts from the one issuer in the configuration. Its document must name that same
issuer, and only the addresses in it are used; nothing in a token can add one. The document and the
keys are kept for an hour. A token signed with a key we do not hold makes us read the keys again at
once, so a provider may change its keys whenever it likes, but not more often than every few
seconds.
"""

import base64
import json
import re
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Any
from urllib.parse import parse_qsl, quote_plus, urlencode, urlsplit, urlunsplit

from trustgrid.auth.sso_errors import SsoFailedError, SsoOffError, SsoUnavailableError
from trustgrid.auth.sso_http import SsoFetch, fetch
from trustgrid.auth.sso_token import SigningKey, UnknownKeyError, check_id_token, signing_keys
from trustgrid.collect.http import HttpRequest, HttpResponse
from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.core.network import require_external_calls

log = get_logger("trustgrid.auth")

KEEP_SECONDS = 3600
KEEP_FAILURE_SECONDS = 5  # so a provider that is down is not asked once per visitor
NEW_KEYS_SECONDS = 10
MAX_AT_ONCE = 8  # a slow provider may hold this many of our workers, and no more
USER_AGENT = "TRUSTGRID-sso"
_ADDRESS = re.compile(r"[A-Za-z0-9\-._~:/?\[\]@!$&'()*+,;=%]{1,2048}")  # no space, \ or #
# RFC 6749 5.2. Only these are ever repeated in our log; anything else could be free text.
_OAUTH_ERRORS = frozenset(
    {
        "invalid_request",
        "invalid_client",
        "invalid_grant",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_scope",
    }
)


@dataclass(frozen=True)
class Metadata:
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    secret_in_body: bool  # the provider does not take the client secret in a header
    scopes: tuple[str, ...]


@dataclass(frozen=True)
class _Kept:
    until: float
    value: Any = None
    failure: str | None = None


def _json_object(answer: HttpResponse) -> dict[str, Any]:
    try:
        found = json.loads(answer.body)
    except (ValueError, RecursionError):
        raise SsoUnavailableError("not_json") from None
    if not isinstance(found, dict):
        raise SsoUnavailableError("not_json")
    return found


def _address(value: object, issuer_host: str) -> str:
    """An address from the discovery document, if it is one we are willing to use."""
    bad = SsoUnavailableError("bad_endpoint")
    if not isinstance(value, str) or not _ADDRESS.fullmatch(value):
        raise bad
    try:
        parts = urlsplit(value)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise bad from None
    if parts.scheme != "https" or not host or "@" in parts.netloc:
        raise bad
    if host != issuer_host:
        # Google and others use several hosts. Another one must at least be an ordinary name on
        # the internet; auth/sso_http.py also checks the address it leads to.
        try:
            ip_address(host)
            raise bad
        except ValueError:
            pass
        if port not in (None, 443) or "." not in host.strip("."):
            raise bad
    return value


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


class SsoProvider:
    def __init__(
        self,
        settings: Settings,
        fetch: SsoFetch = fetch,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not (settings.sso_issuer and settings.sso_client_id and settings.sso_client_secret):
            raise SsoOffError
        self._settings = settings
        self._issuer = settings.sso_issuer
        self._client_id = settings.sso_client_id
        self._client_secret = settings.sso_client_secret
        self._fetch = fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._kept: dict[str, _Kept] = {}
        self._new_keys_from = clock()
        self._places = threading.BoundedSemaphore(MAX_AT_ONCE)

    # What the sign-in needs -------------------------------------------------------------------
    def authorization_url(self, *, state: str, nonce: str, challenge: str) -> str:
        """Where the browser goes to sign in."""
        with self._place():
            metadata = self._metadata()
        ours = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": self._settings.sso_redirect_uri,
            "scope": " ".join(metadata.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        parts = urlsplit(metadata.authorization_endpoint)
        theirs = [(k, v) for k, v in parse_qsl(parts.query) if k not in ours]
        return urlunsplit(parts._replace(query=urlencode([*theirs, *ours.items()])))

    def claims_for(self, code: str, *, verifier: str, nonce: str) -> dict[str, Any]:
        """Swap the code for an ID token, and return its claims once every check has passed."""
        with self._place():
            token = self._id_token(self._metadata(), code, verifier)
            try:
                return self._check(token, self._keys(), nonce)
            except UnknownKeyError:
                pass
            try:
                return self._check(token, self._keys(again=True), nonce)
            except UnknownKeyError:
                raise SsoFailedError("token_key") from None

    def _check(self, token: str, keys: list[SigningKey], nonce: str) -> dict[str, Any]:
        return check_id_token(
            token, keys, issuer=self._issuer, client_id=self._client_id, nonce=nonce
        )

    # The three calls --------------------------------------------------------------------------
    def _call(self, request: HttpRequest) -> HttpResponse:
        require_external_calls(self._settings, "single sign-on")
        elsewhere = urlsplit(request.url).hostname != urlsplit(self._issuer).hostname
        return self._fetch(request, elsewhere)

    def _read(self, url: str) -> dict[str, Any]:
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        answer = self._call(HttpRequest(url, headers))
        if answer.status != 200:
            raise SsoUnavailableError("unexpected_status")
        return _json_object(answer)

    def _metadata(self) -> Metadata:
        return self._keep("metadata", self._discover)

    def _discover(self) -> Metadata:
        host = urlsplit(self._issuer).hostname or ""
        base = _address(self._issuer, host).rstrip("/")
        document = self._read(f"{base}/.well-known/openid-configuration")
        if document.get("issuer") != self._issuer:
            raise SsoUnavailableError("other_issuer")
        ways = _strings(document.get("token_endpoint_auth_methods_supported"))
        scopes = ["openid", "email", "profile"]
        groups = self._settings.sso_groups_claim
        if groups in _strings(document.get("scopes_supported")) and groups not in scopes:
            scopes.append(groups)  # Okta sends groups only when asked
        return Metadata(
            authorization_endpoint=_address(document.get("authorization_endpoint"), host),
            token_endpoint=_address(document.get("token_endpoint"), host),
            jwks_uri=_address(document.get("jwks_uri"), host),
            secret_in_body="client_secret_post" in ways and "client_secret_basic" not in ways,
            scopes=tuple(scopes),
        )

    def _keys(self, *, again: bool = False) -> list[SigningKey]:
        address = self._metadata().jwks_uri

        def load() -> list[SigningKey]:
            keys = signing_keys(self._read(address))
            if not keys:
                raise SsoUnavailableError("no_keys")
            return keys

        return self._keep("keys", load, again=again)

    def _id_token(self, metadata: Metadata, code: str, verifier: str) -> str:
        secret = self._client_secret.get_secret_value()
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self._settings.sso_redirect_uri,
            "code_verifier": verifier,
        }
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": USER_AGENT,
        }
        if metadata.secret_in_body:
            form |= {"client_id": self._client_id, "client_secret": secret}
        else:
            pair = f"{quote_plus(self._client_id)}:{quote_plus(secret)}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        body = urlencode(form).encode()
        answer = self._call(HttpRequest(metadata.token_endpoint, headers, "POST", body))
        if answer.status in (400, 401, 403):
            try:
                said = _json_object(answer).get("error")
            except SsoUnavailableError:
                said = None
            known = said if isinstance(said, str) and said in _OAUTH_ERRORS else "other"
            log.warning("sso_code_refused", provider_error=known)
            raise SsoFailedError("code_refused")
        if answer.status != 200:
            raise SsoUnavailableError("unexpected_status")
        token = _json_object(answer).get("id_token")
        if not isinstance(token, str):
            raise SsoFailedError("no_token")
        return token

    # Keeping answers, and our own workers -------------------------------------------------------
    def _keep[T](self, name: str, load: Callable[[], T], *, again: bool = False) -> T:
        with self._lock:  # one asks, the others wait for its answer
            now = self._clock()
            kept = self._kept.get(name)
            if again and now >= self._new_keys_from:
                self._new_keys_from = now + NEW_KEYS_SECONDS
                kept = None
            if kept is None or now >= kept.until:
                try:
                    kept = _Kept(now + KEEP_SECONDS, load())
                except SsoUnavailableError as error:
                    kept = _Kept(self._clock() + KEEP_FAILURE_SECONDS, failure=error.reason)
                    log.warning("sso_provider_problem", what=name, reason=error.reason)
                self._kept[name] = kept
        if kept.failure is not None:
            raise SsoUnavailableError(kept.failure)
        value: T = kept.value
        return value

    @contextmanager
    def _place(self) -> Iterator[None]:
        if not self._places.acquire(timeout=1):
            raise SsoUnavailableError("busy")
        try:
            yield
        finally:
            self._places.release()
