"""Login, refresh, logout and token checks (FND-04).

Rules enforced here:
- Wrong password and unknown email give the same answer, after the same time. That includes the
  lock: attempts on an address without an account are counted and refused in the same way.
- Five failures lock the account for a while; the lock applies even to the correct password.
  Each attempt is reserved atomically before the password is checked, so parallel guesses
  cannot exceed the limit.
- Refresh tokens are single use. Presenting a used one means it was stolen or replayed, so the
  whole login session is revoked.
- Passwords, tokens and raw email addresses are never logged.
- With single sign-on enforced (FND-16), a password works only for the listed local administrators.
  Everyone else gets one answer, after the same time, whether or not they have an account. While it
  is on but not enforced, an account linked to a person at the provider cannot use a password: the
  provider decides who still has access (auth/users.py has the exceptions).
- A session has an end that refreshing does not move, and no token outlives it.
"""

import hashlib
import math
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import NoReturn

from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from trustgrid.audit.recorder import AuditActor, record
from trustgrid.audit.repository import AuditReader
from trustgrid.auth.mfa import MfaService
from trustgrid.auth.passwords import (
    PasswordPolicyError,
    dummy_hash,
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_password,
)
from trustgrid.auth.policy import OrgAccessPolicy, PolicyRepository, ip_is_allowed
from trustgrid.auth.secret_box import box_from_settings
from trustgrid.auth.sso_errors import PasswordSignInOffError
from trustgrid.auth.tokens import (
    InvalidAccessTokenError,
    decode_access_token,
    decode_challenge_token,
    issue_access_token,
    issue_challenge_token,
)
from trustgrid.auth.users import create_user, may_use_password, normalize_email
from trustgrid.core.config import Settings
from trustgrid.core.errors import (
    AccountLockedError,
    InvalidCodeError,
    InvalidCredentialsError,
    InvalidRequestError,
    IpNotAllowedError,
    UnauthorizedError,
    WrongPortalError,
)
from trustgrid.core.logging import get_logger
from trustgrid.db.auth_repository import (
    AuthSessionRepository,
    UnknownSignInRepository,
    UserRepository,
)
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.user import AuthSession, Portal, Role, UserAccount, portal_of

log = get_logger("trustgrid.auth")


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    refresh_token: str
    expires_in: int


@dataclass(frozen=True)
class MfaChallenge:
    """Returned instead of tokens when the user has MFA: the password step passed, the second
    step is still to come."""

    challenge_token: str
    expires_in: int


@dataclass(frozen=True)
class AuthContext:
    user: UserAccount
    session_id: str
    # What the user must finish first, if anything: "password_change" or "mfa_enrolment". Routes
    # that need a permission refuse until it is done.
    restriction: str | None = None


# How long refusing a sign-in takes, at least. It is far more than writing the refusal down takes,
# which happens only for a real account, so the time does not tell whether there is one.
REFUSAL_SECONDS = 0.25
# Starts the refresh token of a session whose second factor was checked by the identity provider.
# The whole token is what is stored (as a hash), so nobody can add this to one of theirs.
_PROVIDER_MFA = "pmfa."

ANONYMOUS = AuditActor(None, None, "anonymous")  # someone who has not signed in


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _fingerprint(email: str) -> str:
    """A short, one-way label so repeated attempts can be correlated without logging the address."""
    return _sha256(email.strip().lower())[:12]


def _wait_since(started: float) -> None:
    time.sleep(max(0.0, REFUSAL_SECONDS - (time.monotonic() - started)))


class AuthService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._users = UserRepository(session)
        self._unknown = UnknownSignInRepository(session)
        self._sessions = AuthSessionRepository(session)
        self._mfa = MfaService(session, settings)
        self._policies = PolicyRepository(session)

    def _policy_for(self, user: UserAccount | None) -> OrgAccessPolicy | None:
        if user is None or not user.organization_id:
            return None
        prev_scope = self._session.info.get("organization_id")
        if prev_scope is None:
            scope_session(self._session, user.organization_id)
        try:
            return self._policies.get(user.organization_id)
        finally:
            if prev_scope is None:
                scope_session(self._session, None)

    def _enforce_ip_policy(
        self, user: UserAccount, client_ip: str | None, *, audit_failure: bool
    ) -> None:
        policy = self._policy_for(user)
        if policy is None or not policy.ip_allowlist:
            return
        if ip_is_allowed(client_ip, policy.ip_allowlist):
            return
        log.warning(
            "access_denied_ip_policy", user_id=user.id, organization_id=user.organization_id
        )
        if audit_failure:
            self._record_failure(user, "ip_not_allowed", locked=False)
            self._session.commit()
        raise IpNotAllowedError

    @property
    def mfa(self) -> MfaService:
        return self._mfa

    def create_user(
        self, email: str, password: str, role: Role, organization_id: str | None = None
    ) -> UserAccount:
        return create_user(self._session, email, password, role, organization_id)

    def login(
        self,
        email: str,
        password: str,
        portal: Portal | None = None,
        *,
        client_ip: str | None = None,
    ) -> TokenPair | MfaChallenge:
        """The password step. `portal` is the sign-in page used; None accepts every account."""
        if self._passwords_are_off_for(email):
            self._refuse_password(email)
        started = time.monotonic()
        try:
            return self._check_password(email, password, portal, client_ip=client_ip)
        except (InvalidCredentialsError, AccountLockedError):
            self._session.rollback()  # nothing is held while waiting
            _wait_since(started)
            raise

    def _check_password(
        self,
        email: str,
        password: str,
        portal: Portal | None,
        *,
        client_ip: str | None = None,
    ) -> TokenPair | MfaChallenge:
        now = datetime.now(UTC)
        try:
            user = self._users.get_by_email(normalize_email(email))
        except ValueError:
            user = None

        if user is None:
            self._refuse_unknown(email, password, now)

        # Spend an attempt first, atomically, and commit it so parallel guesses see each other.
        # Only then is the password checked, so at most `lockout_threshold` guesses are ever
        # verified, however many requests arrive at once.
        attempts = self._reserve_attempt(user.id, now)

        if not verify_password(user.password_hash, password):
            self._register_failure(user.id, attempts, now)
            raise InvalidCredentialsError
        if not user.is_active:
            self._users.clear_login_failures(user.id)
            self._record_failure(user, "inactive_user", locked=False)
            self._session.commit()
            log.warning("login_failed", reason="inactive_user", user_id=user.id)
            raise InvalidCredentialsError
        if not may_use_password(user, self._settings):
            # They gave the right password, so they may know. With MFA the attempt stays spent.
            if not user.mfa_enabled:
                self._users.clear_login_failures(user.id)
            reason = "passwords_off" if self._settings.sso_enforced else "uses_single_sign_on"
            self._record_failure(user, reason, locked=False)
            self._session.commit()
            log.warning("login_failed", reason=reason, user_id=user.id)
            raise PasswordSignInOffError(
                "This account has no password sign-in. Use single sign-on."
            )
        home = portal_of(user.role)
        if portal is not None and portal is not home:
            # With MFA the attempt stays spent, for the reason given below.
            if not user.mfa_enabled:
                self._users.clear_login_failures(user.id)
            self._record_failure(user, "wrong_portal", locked=False)
            self._session.commit()
            log.warning("login_failed", reason="wrong_portal", user_id=user.id)
            raise WrongPortalError(home.value)

        if needs_rehash(user.password_hash):
            self._users.set_password_hash(user.id, hash_password(password))
        self._enforce_ip_policy(user, client_ip, audit_failure=True)
        if user.mfa_enabled:
            return self._challenge(user, now, sso=False)
        return self._start_session(user, self._sessions.create(user.id, now), now, mfa=False)

    def _refuse_unknown(self, email: str, password: str, now: datetime) -> NoReturn:
        """No account has this address. The steps, the work and the answers are those of a wrong
        password for one that exists, the lock included."""
        who = _fingerprint(email)
        address = box_from_settings(self._settings).mac(f"sign-in:{email.strip().lower()}")
        attempts, locked_until = self._unknown.reserve_login_attempt(address, now)
        self._session.commit()
        self._refuse_if_locked(attempts, locked_until, now, email_hash=who)
        verify_password(dummy_hash(), password)
        if attempts >= self._settings.lockout_threshold:
            self._unknown.lock(address, now + timedelta(minutes=self._settings.lockout_minutes))
        self._session.commit()
        log.warning("login_failed", reason="unknown_user", email_hash=who, attempts=attempts)
        raise InvalidCredentialsError

    def sign_in_from_provider(
        self, user: UserAccount, *, provider_mfa: bool, client_ip: str | None = None
    ) -> TokenPair | MfaChallenge:
        """Finish a single sign-on for an account that was just checked (auth/sso.py). Our own
        second factor still applies unless the provider says it asked for one."""
        now = datetime.now(UTC)
        self._enforce_ip_policy(user, client_ip, audit_failure=True)
        if user.mfa_enabled and not provider_mfa:
            return self._challenge(user, now, sso=True)
        auth_session = self._sessions.create(user.id, now, sso=True)
        return self._start_session(
            user, auth_session, now, mfa=provider_mfa, provider_mfa=provider_mfa
        )

    def enforce_login_policy(
        self,
        user: UserAccount,
        *,
        portal: Portal | None = None,
        client_ip: str | None = None,
    ) -> None:
        """Check portal match and org IP allowlist before completing non-password sign-in."""
        home = portal_of(user.role)
        if portal is not None and portal is not home:
            self._record_failure(user, "wrong_portal", locked=False)
            self._session.commit()
            raise WrongPortalError(home.value)
        self._enforce_ip_policy(user, client_ip, audit_failure=True)

    def start_passkey_session(self, user: UserAccount, now: datetime) -> TokenPair:
        """Issue session tokens after a verified phishing-resistant FIDO2/WebAuthn assertion."""
        auth_session = self._sessions.create(user.id, now, sso=False)
        return self._start_session(user, auth_session, now, mfa=True, provider_mfa=True)

    def record_refusal(self, user: UserAccount, reason: str, *, end_sessions: bool = False) -> None:
        """Write down that a real account was refused without its password being checked. No
        lockout slows these down, so no more are written than a lockout would let through."""
        now = datetime.now(UTC)
        ended = end_sessions and bool(self.sessions_of(user.id))
        if end_sessions:  # one that waits for its second factor too
            self._sessions.revoke_all_for_user(user.id, now)
        _, recent = AuditReader(self._session).search(
            organization_id=None,
            actor=None,
            action="auth.failed_attempt",
            target_type="user",
            target_id=user.id,
            since=now - timedelta(minutes=self._settings.lockout_minutes),
            until=None,
            limit=1,
            offset=0,
        )
        if ended or recent < self._settings.lockout_threshold:
            facts = {"sessions_ended": True} if ended else {}
            self._record_failure(user, reason, locked=False, **facts)
        self._session.commit()

    def _passwords_are_off_for(self, email: str) -> bool:
        listed = self._settings.sso_local_admins
        return self._settings.sso_enforced and email.strip().lower() not in listed

    def _refuse_password(self, email: str) -> NoReturn:
        started = time.monotonic()
        log.warning("login_failed", reason="passwords_off", email_hash=_fingerprint(email))
        try:
            address = normalize_email(email)
        except ValueError:
            address = ""
        try:
            user = self._users.get_by_email(address)
            if user is not None:
                self.record_refusal(user, "passwords_off")
            else:  # changes nothing, but waits its turn to write like the other case
                self._users.clear_login_failures("")
        except OperationalError:  # a busy database must not make the answer different
            log.error("refusal_not_recorded", email_hash=_fingerprint(email))
        self._session.rollback()  # nothing is held while waiting
        _wait_since(started)
        raise PasswordSignInOffError

    def _challenge(self, user: UserAccount, now: datetime, *, sso: bool) -> MfaChallenge:
        """The session is made now, so that whatever ends this user's sessions ends it too, and it
        knows how they signed in. It has no tokens until the second step starts it."""
        minutes = self._settings.mfa_challenge_minutes
        self._sessions.forget_unfinished(user.id, now - timedelta(minutes=minutes))
        waiting = self._sessions.create(user.id, now, sso=sso)
        # Only a full sign-in clears the failure count. If this step cleared it, someone who
        # knows the password could guess codes without limit by signing in again.
        challenge = issue_challenge_token(
            secret=self._settings.jwt_secret.get_secret_value(),
            user_id=user.id,
            session_id=waiting.id,
            minutes=minutes,
            now=now,
        )
        self._session.commit()
        log.info("login_mfa_required", user_id=user.id)
        return MfaChallenge(challenge, minutes * 60)

    def _start_session(
        self,
        user: UserAccount,
        auth_session: AuthSession,
        now: datetime,
        *,
        mfa: bool,
        provider_mfa: bool = False,
    ) -> TokenPair:
        sso = auth_session.sso
        self._users.record_login(user.id, now)
        tokens = self._issue_tokens(auth_session, now, provider_mfa=provider_mfa, user=user)
        self._record_login(user, auth_session.id, mfa=mfa, sso=sso)
        self._session.commit()
        log.info("login_succeeded", user_id=user.id, session_id=auth_session.id, mfa=mfa, sso=sso)
        return tokens

    def _end_of(self, auth_session: AuthSession, user: UserAccount | None = None) -> datetime:
        """When a session is over, however often it was refreshed."""
        if auth_session.sso:  # sooner, so that the provider is asked again
            end = auth_session.created_at + timedelta(hours=self._settings.sso_session_hours)
        else:
            end = auth_session.created_at + timedelta(days=self._settings.session_max_days)
        owner = user if user is not None else self._users.get(auth_session.user_id)
        policy = self._policy_for(owner)
        if policy is not None and policy.session_max_hours is not None:
            org_end = auth_session.created_at + timedelta(hours=policy.session_max_hours)
            end = min(end, org_end)
        return end

    def verify_mfa(
        self, challenge_token: str, code: str, *, client_ip: str | None = None
    ) -> TokenPair:
        """The second step of a sign-in: a current code or an unused recovery code. Wrong codes
        count toward the same lockout as wrong passwords."""
        now = datetime.now(UTC)
        try:
            user_id, session_id = decode_challenge_token(
                challenge_token, self._settings.jwt_secret.get_secret_value()
            )
        except InvalidAccessTokenError:
            raise UnauthorizedError from None
        user = self._users.get(user_id)
        waiting = self._sessions.get(session_id)
        if (
            user is None
            or not user.is_active
            or not user.mfa_enabled
            or waiting is None
            or waiting.user_id != user.id
            or waiting.revoked_at is not None
            or not (waiting.sso or may_use_password(user, self._settings))
        ):
            raise UnauthorizedError
        attempts = self._reserve_attempt(user.id, now)
        if not self._mfa.check(user.id, code, now):
            self._session.rollback()
            self._register_failure(user.id, attempts, now, reason="bad_code")
            raise InvalidCodeError
        started = self._sessions.get(session_id) if self._sessions.begin(session_id, now) else None
        if started is None:  # ended a moment ago, or this challenge was used before
            self._session.rollback()  # the code was not needed, so it is not used up
            raise UnauthorizedError
        self._enforce_ip_policy(user, client_ip, audit_failure=True)
        return self._start_session(user, started, now, mfa=True)

    def change_password(self, auth: "AuthContext", current: str, new: str) -> None:
        """Change the signed-in user's own password. The current password must be right and a
        wrong one counts toward the lockout. The user's other sessions end."""
        user = auth.user
        now = datetime.now(UTC)
        attempts = self._reserve_attempt(user.id, now)
        if not verify_password(user.password_hash, current):
            self._register_failure(user.id, attempts, now, reason="bad_current_password")
            raise InvalidCredentialsError
        self._users.clear_login_failures(user.id)
        try:
            if new == current:
                raise PasswordPolicyError("The new password must be different from the old one")
            validate_password_strength(new)
        except PasswordPolicyError as error:
            self._session.commit()
            raise InvalidRequestError(str(error)) from None
        self._users.change_password(user.id, hash_password(new), must_change=False)
        self._sessions.revoke_others(user.id, auth.session_id, now)
        record(  # that it changed, never the password
            self._session,
            "auth.password_changed",
            target_type="user",
            target_id=user.id,
            after={"other_sessions_ended": True},
            organization_id=user.organization_id,
        )
        self._session.commit()
        log.info("password_changed", user_id=user.id)

    def sessions_of(self, user_id: str) -> list["AuthSession"]:
        """Those that still work, newest first."""
        now = datetime.now(UTC)
        return [s for s in self._sessions.active_for_user(user_id, now) if self._end_of(s) > now]

    def revoke_session(self, user_id: str, session_id: str) -> bool:
        revoked = self._sessions.revoke_one_of_user(user_id, session_id, datetime.now(UTC))
        if revoked:
            record(
                self._session,
                "auth.session_revoked",
                target_type="session",
                target_id=session_id,
                after={"user_id": user_id},
            )
        self._session.commit()
        if revoked:
            log.info("session_revoked", user_id=user_id, session_id=session_id)
        return revoked

    def refresh(self, refresh_token: str, *, client_ip: str | None = None) -> TokenPair:
        now = datetime.now(UTC)
        stored = self._sessions.get_refresh_token(_sha256(refresh_token))
        if stored is None:
            raise UnauthorizedError("Invalid or expired refresh token")

        if stored.used_at is not None or not self._sessions.mark_refresh_token_used(stored.id, now):
            self._sessions.revoke(stored.session_id, now)
            self._session.commit()
            log.warning("refresh_token_reuse_detected", session_id=stored.session_id)
            raise UnauthorizedError("Invalid or expired refresh token")

        auth_session = self._sessions.get(stored.session_id)
        user = self._users.get(auth_session.user_id) if auth_session else None
        if (
            auth_session is None
            or auth_session.revoked_at is not None
            or stored.expires_at <= now
            or self._end_of(auth_session, user) <= now
            or user is None
            or not user.is_active
            or not (auth_session.sso or may_use_password(user, self._settings))
        ):
            self._sessions.revoke(stored.session_id, now)  # a no-op if it does not exist
            self._session.commit()
            raise UnauthorizedError("Invalid or expired refresh token")

        self._enforce_ip_policy(user, client_ip, audit_failure=True)
        tokens = self._issue_tokens(
            auth_session, now, provider_mfa=refresh_token.startswith(_PROVIDER_MFA), user=user
        )
        self._session.commit()
        return tokens

    def logout(self, session_id: str) -> None:
        self._sessions.revoke(session_id, datetime.now(UTC))
        record(self._session, "auth.logout", target_type="session", target_id=session_id)
        self._session.commit()
        log.info("logout", session_id=session_id)

    def authenticate(self, access_token: str, *, client_ip: str | None = None) -> AuthContext:
        """Check an access token and return who it belongs to. Also verifies, on every call, that
        the login session was not revoked and the user is still active."""
        try:
            claims = decode_access_token(access_token, self._settings.jwt_secret.get_secret_value())
        except InvalidAccessTokenError:
            raise UnauthorizedError from None
        auth_session = self._sessions.get(claims.session_id)
        user = self._users.get(claims.user_id) if auth_session is not None else None
        if (
            auth_session is None
            or auth_session.revoked_at is not None
            or auth_session.user_id != claims.user_id
            or user is None
            or not user.is_active
            or self._end_of(auth_session, user) <= datetime.now(UTC)
        ):
            raise UnauthorizedError
        self._enforce_ip_policy(user, client_ip, audit_failure=False)
        return AuthContext(
            user=user,
            session_id=auth_session.id,
            restriction=self._restriction_of(user, claims.provider_mfa, sso=auth_session.sso),
        )

    def _restriction_of(self, user: UserAccount, provider_mfa: bool, *, sso: bool) -> str | None:
        # Who came through the provider did not use the password that has to be changed.
        if user.must_change_password and not sso:
            return "password_change"
        policy = self._policy_for(user)
        org_mfa = bool(policy and policy.require_mfa)
        needs_mfa = user.role in self._settings.mfa_required_roles or org_mfa
        if needs_mfa and not user.mfa_enabled and not provider_mfa:
            return "mfa_enrolment"
        return None

    def _reserve_attempt(self, user_id: str, now: datetime) -> int:
        """Count one attempt (a password or a code) and refuse if the account is locked or the
        allowance is already used up. Returns the attempts used, this one included."""
        attempts, locked_until = self._users.reserve_login_attempt(user_id, now)
        self._session.commit()
        self._refuse_if_locked(attempts, locked_until, now, user_id=user_id)
        return attempts

    def _refuse_if_locked(
        self, attempts: int, locked_until: datetime | None, now: datetime, **who: str
    ) -> None:
        if locked_until is not None and locked_until > now:
            log.warning("login_blocked", **who)
            # Another request may have set the lock a moment after this one read the clock.
            left = math.ceil((locked_until - now).total_seconds())
            raise AccountLockedError(min(left, self._settings.lockout_minutes * 60))
        if attempts > self._settings.lockout_threshold:
            # The allowance is used up but the request that sets the lock is still checking its
            # credential. Refuse without checking this guess.
            log.warning("login_blocked", **who)
            raise AccountLockedError(self._settings.lockout_minutes * 60)

    def _register_failure(
        self, user_id: str, attempts: int, now: datetime, reason: str = "bad_password"
    ) -> None:
        locked = attempts >= self._settings.lockout_threshold
        if locked:
            until = now + timedelta(minutes=self._settings.lockout_minutes)
            self._users.lock(user_id, until)
            log.warning("account_locked", user_id=user_id, attempts=attempts)
        else:
            log.warning("login_failed", reason=reason, user_id=user_id, attempts=attempts)
        failed = self._users.get(user_id)
        if failed is not None:
            self._record_failure(failed, reason, locked=locked)
        self._session.commit()  # the failure must survive the error we are about to raise

    def _record_failure(
        self, user: UserAccount, reason: str, *, locked: bool, **facts: bool
    ) -> None:
        """A failed attempt on a real account. Attempts on unknown accounts are not written: they
        are unlimited, and a log nobody can trim must not grow at an attacker's pace."""
        record(
            self._session,
            "auth.failed_attempt",
            target_type="user",
            target_id=user.id,
            after={"reason": reason, "locked": locked, **facts},
            organization_id=user.organization_id,
            actor=ANONYMOUS,
        )

    def _record_login(
        self, user: UserAccount, session_id: str, *, mfa: bool, sso: bool = False
    ) -> None:
        how = {"method": "single sign-on"} if sso else {}
        record(
            self._session,
            "auth.login",
            target_type="user",
            target_id=user.id,
            after={"mfa": mfa, "session_id": session_id, **how},
            organization_id=user.organization_id,
            actor=AuditActor(user.id, user.email, user.role.value),
        )

    def _issue_tokens(
        self,
        auth_session: AuthSession,
        now: datetime,
        *,
        provider_mfa: bool,
        user: UserAccount | None = None,
    ) -> TokenPair:
        owner = user if user is not None else self._users.get(auth_session.user_id)
        policy = self._policy_for(owner)
        end = self._end_of(auth_session, owner)
        access_minutes = self._settings.access_token_minutes
        if policy is not None and policy.access_token_minutes is not None:
            access_minutes = min(access_minutes, policy.access_token_minutes)
        access_ends = min(now + timedelta(minutes=access_minutes), end)
        access = issue_access_token(
            secret=self._settings.jwt_secret.get_secret_value(),
            user_id=auth_session.user_id,
            session_id=auth_session.id,
            minutes=access_minutes,
            now=now,
            provider_mfa=provider_mfa,
            not_after=end,
        )
        refresh = (_PROVIDER_MFA if provider_mfa else "") + secrets.token_urlsafe(32)
        self._sessions.add_refresh_token(
            auth_session.id,
            _sha256(refresh),
            now,
            min(now + timedelta(days=self._settings.refresh_token_days), end),
        )
        return TokenPair(
            access_token=access,
            refresh_token=refresh,
            expires_in=int((access_ends - now).total_seconds()),
        )
