"""Authenticator-app MFA for application users (FND-13): set up, confirm, check, reset.

The secret is shown once, at setup, and stored encrypted. MFA is in force only after the user
proves their app works by sending a valid code. A code can be used once (its time step is
recorded); recovery codes can be used once each.
"""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import record
from trustgrid.auth.recovery import generate_recovery_codes, normalize_recovery_code
from trustgrid.auth.secret_box import SecretBox, box_for_session
from trustgrid.auth.totp import new_secret, provisioning_uri, step_of, verify_code
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, InvalidCodeError
from trustgrid.core.logging import get_logger
from trustgrid.db.auth_repository import UserMfaRepository
from trustgrid.schemas.user import UserAccount

log = get_logger("trustgrid.auth")
ISSUER = "TRUSTGRID"


@dataclass(frozen=True)
class MfaSetup:
    secret: str
    otpauth_uri: str
    recovery_codes: list[str]


class MfaService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._session = session
        self._repository = UserMfaRepository(session)
        self._box: SecretBox = box_for_session(session, settings)

    def setup(self, user: UserAccount) -> MfaSetup:
        """Start enrolment. Returns the secret and the recovery codes, the only time they are
        shown. Doing it again before confirming replaces them."""
        if user.mfa_enabled:
            raise ConflictError("MFA is already turned on")
        secret = new_secret()
        codes = generate_recovery_codes()
        self._repository.save_pending(
            user.id, self._box.seal(secret), [self._box.mac(code) for code in codes]
        )
        record(  # that a setup was started, never the secret or the recovery codes
            self._session,
            "auth.mfa_setup",
            target_type="user",
            target_id=user.id,
            after={"pending": True},
            organization_id=user.organization_id,
        )
        self._session.commit()
        log.info("mfa_setup_started", user_id=user.id)
        return MfaSetup(
            secret=secret,
            otpauth_uri=provisioning_uri(secret, issuer=ISSUER, account=user.email),
            recovery_codes=codes,
        )

    def confirm(self, user: UserAccount, code: str) -> None:
        if user.mfa_enabled:
            raise ConflictError("MFA is already turned on")
        stored = self._repository.get(user.id)
        if stored is None or stored.confirmed:
            raise ConflictError("Start the setup first")
        secret = self._box.open(stored.secret_encrypted)
        if secret is None:
            log.error("mfa_secret_unreadable", user_id=user.id)
            raise ConflictError("The setup cannot be read: start it again")
        now = datetime.now(UTC)
        step = verify_code(secret, code, step_of(now.timestamp()), last_step=None)
        if step is None:
            log.warning("mfa_confirm_failed", user_id=user.id)
            raise InvalidCodeError
        if not self._repository.activate(user.id, step, now):
            raise ConflictError("MFA is already turned on")
        record(
            self._session,
            "auth.mfa_enabled",
            target_type="user",
            target_id=user.id,
            before={"mfa_enabled": False},
            after={"mfa_enabled": True},
            organization_id=user.organization_id,
        )
        self._session.commit()
        log.info("mfa_enabled", user_id=user.id)

    def check(self, user_id: str, code: str, now: datetime) -> bool:
        """Is this a valid second factor right now: a current code that was not used before, or an
        unused recovery code? A valid one is spent. The caller commits."""
        stored = self._repository.get(user_id)
        if stored is None or not stored.confirmed:
            return False
        secret = self._box.open(stored.secret_encrypted)
        if secret is None:
            log.error("mfa_secret_unreadable", user_id=user_id)
            return False
        step = verify_code(secret, code, step_of(now.timestamp()), stored.last_step)
        if step is not None:
            return self._repository.advance_step(user_id, step)
        recovery = normalize_recovery_code(code)
        if recovery is not None:
            used = self._repository.use_recovery_code(user_id, self._box.mac(recovery), now)
            if used:
                log.info("mfa_recovery_code_used", user_id=user_id)
            return used
        return False

    def reset(self, user_id: str) -> None:
        """Remove a user's MFA. The caller commits."""
        self._repository.remove(user_id)
