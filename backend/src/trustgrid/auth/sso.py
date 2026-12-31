"""Single sign-on through OpenID Connect (FND-16): authorization code flow with PKCE.

A sign-in starts and ends in the same browser. What it needs to remember (state, nonce, PKCE
verifier) is sealed into a short-lived httpOnly cookie, and each one can be finished once. The
provider sends the browser to the web app's own page, which calls our callback from the same site,
so the cookie can be SameSite=Strict.

Who gets in is decided by the groups in the ID token at every sign-in, never by an older role here.
A person is known by issuer and subject. An address only counts the first time, and only links an
account that exists already if the provider vouches for the address.
"""

import base64
import hashlib
import hmac
import json
import secrets
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, NoReturn

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import record
from trustgrid.auth.passwords import hash_password
from trustgrid.auth.secret_box import SecretBox
from trustgrid.auth.service import AuthService, MfaChallenge, TokenPair
from trustgrid.auth.sso_errors import (
    SsoFailedError,
    SsoNoAccessError,
    SsoOffError,
    SsoUnavailableError,
)
from trustgrid.auth.sso_http import SsoFetch, fetch
from trustgrid.auth.sso_provider import SsoProvider
from trustgrid.auth.users import create_user, may_use_password, normalize_email
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError
from trustgrid.core.logging import get_logger
from trustgrid.db.auth_repository import UserRepository
from trustgrid.db.sso_repository import SsoAccountRepository
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role, UserAccount

log = get_logger("trustgrid.auth")

FLOW_SECONDS = 600  # time to type a password and use an authenticator at the provider
MAX_SUBJECT_LENGTH = 600  # the column
# With several groups the first of these wins. An auditor reads more than a viewer does.
_HIGHEST_FIRST = (Role.ADMIN, Role.ANALYST, Role.AUDITOR, Role.VIEWER)


@dataclass(frozen=True)
class Flow:
    state: str = field(repr=False)
    nonce: str = field(repr=False)
    verifier: str = field(repr=False)
    expires_at: float


@dataclass(frozen=True)
class Person:
    """Who the provider says this is, from a checked ID token."""

    subject: str  # issuer and subject together: a subject alone is unique only at its issuer
    email: str | None
    email_verified: bool | None  # None: the provider does not say
    groups: frozenset[str]
    mfa: bool
    groups_left_out: bool = False


def person_from(claims: Mapping[str, Any], issuer: str, groups_claim: str) -> Person:
    who = claims["sub"]
    subject = f"{issuer} {who}"
    if not who or not who.isprintable() or len(who) > 255 or len(subject) > MAX_SUBJECT_LENGTH:
        raise SsoFailedError("token_subject")
    email = claims.get("email")
    # Plain letters only: some others turn into plain ones in lower case, and would then match
    # somebody else's address.
    if isinstance(email, str) and email.isascii() and email.isprintable():
        try:
            email = normalize_email(email)
        except ValueError:
            email = None
    else:
        email = None
    verified = claims.get("email_verified")
    groups = claims.get(groups_claim)
    named = [groups] if isinstance(groups, str) else groups if isinstance(groups, list) else []
    ways = claims.get("amr")
    elsewhere = claims.get("_claim_names")
    return Person(
        subject=subject,
        email=email,
        email_verified=None if verified is None else verified is True,
        groups=frozenset(name for name in named if isinstance(name, str)),
        mfa=isinstance(ways, list) and "mfa" in ways,
        # Entra ID leaves the groups out of the token for somebody in more than 200
        groups_left_out=isinstance(elsewhere, dict) and groups_claim in elsewhere,
    )


def role_for(groups: frozenset[str], role_map: Mapping[str, str]) -> Role | None:
    given = {role_map[group] for group in groups if group in role_map}
    return next((role for role in _HIGHEST_FIRST if role.value in given), None)


class SsoSignIn:
    """The part before we know who it is. One per app: it holds the provider's keys and which
    sign-ins were finished already."""

    def __init__(self, settings: Settings, fetch: SsoFetch = fetch) -> None:
        if not settings.sso_enabled:
            raise SsoOffError
        self._settings = settings
        self.provider = SsoProvider(settings, fetch)
        key = hashlib.sha256(
            b"trustgrid-sso-v1:" + settings.jwt_secret.get_secret_value().encode()
        ).digest()
        self._box = SecretBox(base64.urlsafe_b64encode(key))  # opens nothing sealed elsewhere
        self._finished: dict[str, float] = {}
        self._lock = threading.Lock()

    def start(self) -> tuple[str, str]:
        """The provider's address for this sign-in, and the sealed cookie that belongs to it."""
        flow = Flow(
            state=secrets.token_urlsafe(32),
            nonce=secrets.token_urlsafe(32),
            verifier=secrets.token_urlsafe(32),
            expires_at=datetime.now(UTC).timestamp() + FLOW_SECONDS,
        )
        digest = hashlib.sha256(flow.verifier.encode()).digest()
        try:
            url = self.provider.authorization_url(
                state=flow.state,
                nonce=flow.nonce,
                challenge=base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
            )
        except SsoUnavailableError as error:
            log.warning("sso_not_started", reason=error.reason)
            raise
        parts = [flow.state, flow.nonce, flow.verifier, flow.expires_at]
        return url, self._box.seal(json.dumps(parts))

    def take(self, cookie: str | None, state: str | None) -> Flow:
        """The sign-in this browser started, if `state` belongs to it. Taking it uses it up."""
        try:
            return self._take(cookie, state)
        except SsoFailedError as error:
            log.warning("sso_failed", reason=error.reason)
            raise

    def _take(self, cookie: str | None, state: str | None) -> Flow:
        opened = self._box.open(cookie) if cookie else None
        if opened is None:
            raise SsoFailedError("not_started_here")
        flow = Flow(*json.loads(opened))
        if not state or not hmac.compare_digest(state.encode(), flow.state.encode()):
            raise SsoFailedError("wrong_state")
        now = datetime.now(UTC).timestamp()
        if flow.expires_at <= now:
            raise SsoFailedError("too_old")
        with self._lock:
            self._finished = {s: until for s, until in self._finished.items() if until > now}
            if flow.state in self._finished:
                raise SsoFailedError("used_before")
            self._finished[flow.state] = flow.expires_at
        return flow

    def identify(self, flow: Flow, code: str | None, error: str | None) -> Person:
        """Ask the provider who this is. `error` is what it sent instead of a code; anybody can
        write in that part of the address, so it is not repeated."""
        try:
            if error is not None or not code:
                raise SsoFailedError("provider_said_no" if error is not None else "no_code")
            claims = self.provider.claims_for(code, verifier=flow.verifier, nonce=flow.nonce)
            return person_from(
                claims, self._settings.sso_issuer or "", self._settings.sso_groups_claim
            )
        except (SsoFailedError, SsoUnavailableError) as problem:
            log.warning("sso_failed", reason=problem.reason)
            raise


class SsoAccounts:
    """The part after: which account it is, and what it may do."""

    def __init__(self, session: Session, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._auth = AuthService(session, settings)
        self._users = UserRepository(session)
        self._accounts = SsoAccountRepository(session)

    def sign_in(self, person: Person) -> TokenPair | MfaChallenge:
        role = role_for(person.groups, self._settings.sso_role_map)
        user = self._accounts.by_subject(person.subject)
        linked = user is not None
        if user is None:
            user = self._by_address(person)
        if user is None:
            if role is None:
                self._refuse(None, "no_mapped_group", person)
            user = self._create(person, role)
        else:
            user = self._bring_up_to_date(user, person, role, linked=linked)
        return self._auth.sign_in_from_provider(user, provider_mfa=person.mfa)

    def _by_address(self, person: Person) -> UserAccount | None:
        """The account this person had before single sign-on. None: they are new here."""
        if person.email is None:
            self._refuse(None, "no_address", person)
        found = self._users.get_by_email(person.email)
        if found is None:
            if person.email_verified is False:
                self._refuse(None, "address_not_verified", person)
            if person.email in self._settings.sso_local_admins:
                self._refuse(None, "local_admin", person)
        elif person.email_verified is not True:
            self._refuse(found, "address_not_verified", person)
        return found

    def _create(self, person: Person, role: Role) -> UserAccount:
        """A new account. Its password is random and shown to nobody."""
        try:
            user = create_user(self._session, person.email or "", secrets.token_urlsafe(48), role)
        except ConflictError:  # the same person, twice at the same moment
            again = self._accounts.by_subject(person.subject)
            if again is None:
                self._refuse(None, "address_taken", person)
            return self._bring_up_to_date(again, person, role, linked=True)
        if not self._accounts.link(user.id, person.subject):
            self._refuse(None, "linked_to_another", person)
        log.info("user_created", user_id=user.id, role=role.value, by="sso")
        if person.email_verified is None:
            # Entra ID never says, so this cannot be refused. But a person may have chosen the
            # address themselves, and it is what others will know this account by.
            log.warning("sso_address_not_vouched_for", user_id=user.id)
        return user

    def _bring_up_to_date(
        self, user: UserAccount, person: Person, role: Role | None, *, linked: bool
    ) -> UserAccount:
        """Check that this account may sign in this way, and give it the role its groups say."""
        if user.email in self._settings.sso_local_admins:
            # The way in when the provider is broken or taken over: it must not depend on it.
            self._refuse(user, "local_admin", person)
        if user.role in ORGANIZATION_ROLES:
            self._refuse(user, "organization_account", person)
        if not user.is_active:
            self._refuse(user, "inactive_user", person)
        if role is None:
            self._refuse(user, "no_mapped_group", person, end_sessions=linked)
        before: dict[str, Any] = {}
        after: dict[str, Any] = {}
        if not linked:
            if not self._accounts.link(user.id, person.subject):
                self._refuse(user, "linked_to_another", person)
            before["single_sign_on"], after["single_sign_on"] = False, True
        if role is not user.role:
            if not self._accounts.set_role(user.id, role):
                self._refuse(user, "last_admin", person)
            before["role"], after["role"] = user.role, role
        now_linked = user.model_copy(update={"sso_linked": True, "role": role})
        if user.must_change_password and not may_use_password(now_linked, self._settings):
            # An administrator knows this password. Nobody can use it now, so it is replaced.
            self._users.change_password(
                user.id, hash_password(secrets.token_urlsafe(48)), must_change=False
            )
            before["must_change_password"], after["must_change_password"] = True, False
        if after:
            record(
                self._session,
                "user.updated",
                target_type="user",
                target_id=user.id,
                before=before,
                after={**after, "by": "single sign-on"},
            )
            log.info("user_updated", user_id=user.id, by="sso", role=role.value)
        self._session.expire_all()
        fresh = self._users.get(user.id)
        if fresh is None:  # pragma: no cover - the row was just read
            raise SsoNoAccessError
        return fresh

    def _refuse(
        self, user: UserAccount | None, reason: str, person: Person, *, end_sessions: bool = False
    ) -> NoReturn:
        """Like a refused password: on the record if there is an account, otherwise in the log."""
        self._session.rollback()
        log.warning(
            "sso_refused",
            reason=reason,
            user_id=user.id if user else None,
            subject_hash=hashlib.sha256(person.subject.encode()).hexdigest()[:12],
            groups_in_token=len(person.groups),
            groups_left_out=person.groups_left_out,
        )
        if user is not None:
            self._auth.record_refusal(user, f"sso_{reason}", end_sessions=end_sessions)
        raise SsoNoAccessError
