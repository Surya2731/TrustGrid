"""Persistence for users, login sessions and refresh tokens. Like the other repositories, these
never commit; the auth service decides when a transaction ends."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import and_, case, delete, exists, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import InstrumentedAttribute, Session

from trustgrid.core.errors import ConflictError
from trustgrid.core.logging import get_logger
from trustgrid.db.models import (
    AuthSessionRecord,
    RecoveryCodeRecord,
    RefreshTokenRecord,
    UnknownSignInRecord,
    UserMfaRecord,
    UserRecord,
)
from trustgrid.schemas.user import AuthSession, Role, StoredRefreshToken, UserAccount

log = get_logger("trustgrid.auth")
MAX_UNKNOWN = 20_000  # addresses without an account that are counted; the oldest give way


def _load_user(record: UserRecord | None) -> UserAccount | None:
    """The account, or None if its role is not one we know: such a user is refused everywhere
    (fail closed) and the event is logged without the role value."""
    if record is None:
        return None
    try:
        return _user_from(record)
    except ValueError:
        log.warning("unknown_role", user_id=record.id)
        return None


def _user_from(record: UserRecord) -> UserAccount:
    return UserAccount(
        id=record.id,
        email=record.email,
        password_hash=record.password_hash,
        role=Role(record.role),
        organization_id=record.organization_id,
        is_active=record.is_active,
        must_change_password=record.must_change_password,
        mfa_enabled=record.mfa_enabled,
        sso_linked=record.sso_subject is not None,
        failed_attempts=record.failed_attempts,
        locked_until=record.locked_until,
        last_login_at=record.last_login_at,
        created_at=record.created_at,
    )


def _session_from(record: AuthSessionRecord) -> AuthSession:
    return AuthSession(
        id=record.id,
        user_id=record.user_id,
        created_at=record.created_at,
        sso=record.sso,
        revoked_at=record.revoked_at,
    )


def _one_more_attempt(
    failed_attempts: InstrumentedAttribute[int],
    locked_until: InstrumentedAttribute[datetime | None],
    now: datetime,
) -> dict[str, Any]:
    """Count one attempt. While locked nothing is counted; a lock that has run out is cleared and
    the count starts again."""
    lock_expired = locked_until.is_not(None) & (locked_until <= now)
    still_locked = locked_until.is_not(None) & (locked_until > now)
    return {
        "failed_attempts": case(
            (still_locked, failed_attempts), (lock_expired, 1), else_=failed_attempts + 1
        ),
        "locked_until": case((lock_expired, None), else_=locked_until),
    }


class UserRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, user: UserAccount) -> UserAccount:
        now = datetime.now(UTC)
        record = UserRecord(
            id=user.id,
            email=user.email,
            password_hash=user.password_hash,
            role=user.role.value,
            organization_id=user.organization_id,
            is_active=user.is_active,
            must_change_password=user.must_change_password,
            mfa_enabled=False,
            failed_attempts=0,
            locked_until=None,
            last_login_at=None,
            created_at=now,
            updated_at=now,
        )
        self._session.add(record)
        try:
            self._session.flush()
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("A user with this email already exists") from None
        return _user_from(record)

    def get(self, user_id: str) -> UserAccount | None:
        return _load_user(self._session.get(UserRecord, user_id))

    def get_by_email(self, email: str) -> UserAccount | None:
        return _load_user(
            self._session.scalars(select(UserRecord).where(UserRecord.email == email)).first()
        )

    def active_passwords(self) -> list[tuple[str, str]]:
        """Address and password hash of everybody who is not switched off."""
        rows = self._session.execute(
            select(UserRecord.email, UserRecord.password_hash)
            .where(UserRecord.is_active.is_(True))
            .order_by(UserRecord.email)
        )
        return [(email, password_hash) for email, password_hash in rows]

    def search(
        self,
        *,
        role: Role | None,
        active: bool | None,
        organization_id: str | None,
        search: str | None,
        limit: int,
        offset: int,
    ) -> tuple[list[UserAccount], int]:
        """One page of users ordered by email, and how many match. A user whose stored role is
        unknown is left out of the list (they cannot sign in either)."""
        conditions = []
        if role is not None:
            conditions.append(UserRecord.role == role.value)
        if active is not None:
            conditions.append(UserRecord.is_active.is_(active))
        if organization_id is not None:
            conditions.append(UserRecord.organization_id == organization_id)
        if search:
            escaped = search.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            conditions.append(func.lower(UserRecord.email).like(f"%{escaped}%", escape="\\"))
        total = self._session.scalar(
            select(func.count()).select_from(UserRecord).where(*conditions)
        )
        records = self._session.scalars(
            select(UserRecord)
            .where(*conditions)
            .order_by(UserRecord.email)
            .limit(limit)
            .offset(offset)
        )
        users = [u for u in map(_load_user, records) if u is not None]
        return users, total or 0

    def change(
        self,
        user_id: str,
        *,
        role: Role,
        organization_id: str | None,
        active: bool,
    ) -> bool:
        """Set a user's role, organization and active state. Returns False, changing nothing, if
        that would leave no active administrator. The check and the change are one UPDATE, so two
        admins demoting each other at the same moment cannot both succeed. The caller commits."""
        current = self._session.get(UserRecord, user_id)
        if current is None:
            return False
        values: dict[str, Any] = {
            "role": role.value,
            "organization_id": organization_id,
            "is_active": active,
            "updated_at": datetime.now(UTC),
        }
        if active and not current.is_active:
            values.update(failed_attempts=0, locked_until=None)  # re-enabling clears a lockout
        condition = [UserRecord.id == user_id]
        was_active_admin = current.role == Role.ADMIN.value and current.is_active
        stays_active_admin = role is Role.ADMIN and active
        if was_active_admin and not stays_active_admin:
            others = exists().where(
                and_(
                    UserRecord.id != user_id,
                    UserRecord.role == Role.ADMIN.value,
                    UserRecord.is_active.is_(True),
                )
            )
            condition.append(others)
            condition.append(UserRecord.role == Role.ADMIN.value)
            condition.append(UserRecord.is_active.is_(True))
        result = self._session.execute(
            update(UserRecord)
            .where(*condition)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        self._session.expire(current)
        return int(result.rowcount) == 1  # type: ignore[attr-defined]

    def reserve_login_attempt(self, user_id: str, now: datetime) -> tuple[int, datetime | None]:
        """Spend one login attempt *before* the password is checked, in a single SQL statement.

        Because the check-and-increment is one atomic UPDATE, parallel guesses are counted one
        after another and cannot all slip under the limit. A lock that has run out is cleared in
        the same statement (the counter restarts at 1), so a burst right after expiry is limited
        too. While the account is locked nothing is counted.

        Returns (attempts used including this one, locked_until). Locked means locked_until is in
        the future. The caller commits, so the reservation is visible to the next attempt.
        """
        self._session.execute(
            update(UserRecord)
            .where(UserRecord.id == user_id)
            .values(**_one_more_attempt(UserRecord.failed_attempts, UserRecord.locked_until, now))
            .execution_options(synchronize_session=False)
        )
        row = self._session.execute(
            select(UserRecord.failed_attempts, UserRecord.locked_until).where(
                UserRecord.id == user_id
            )
        ).one()
        return row.failed_attempts, row.locked_until

    def lock(self, user_id: str, until: datetime) -> None:
        self._session.execute(
            update(UserRecord).where(UserRecord.id == user_id).values(locked_until=until)
        )

    def clear_login_failures(self, user_id: str) -> None:
        self._session.execute(
            update(UserRecord)
            .where(UserRecord.id == user_id)
            .values(failed_attempts=0, locked_until=None)
        )

    def record_login(self, user_id: str, now: datetime) -> None:
        self._session.execute(
            update(UserRecord)
            .where(UserRecord.id == user_id)
            .values(failed_attempts=0, locked_until=None, last_login_at=now, updated_at=now)
        )

    def change_password(self, user_id: str, password_hash: str, *, must_change: bool) -> None:
        """Store a new password and say whether the user must choose another at next sign-in.
        Also clears any lockout: the person has just proved they hold the account."""
        self._session.execute(
            update(UserRecord)
            .where(UserRecord.id == user_id)
            .values(
                password_hash=password_hash,
                must_change_password=must_change,
                failed_attempts=0,
                locked_until=None,
                updated_at=datetime.now(UTC),
            )
        )

    def set_password_hash(self, user_id: str, password_hash: str) -> None:
        self._session.execute(
            update(UserRecord)
            .where(UserRecord.id == user_id)
            .values(password_hash=password_hash, updated_at=datetime.now(UTC))
        )


class UnknownSignInRepository:
    """Failed sign-ins for addresses that have no account, counted by a keyed hash of the address
    exactly as `UserRepository` counts those of an account. Only looked at when there is no account,
    so nothing here can lock anybody out."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def reserve_login_attempt(
        self, address_hash: str, now: datetime
    ) -> tuple[int, datetime | None]:
        """See the method of the same name in `UserRepository`."""
        if not self._count(address_hash, now):
            try:
                with self._session.begin_nested():
                    self._session.add(
                        UnknownSignInRecord(
                            address_hash=address_hash,
                            failed_attempts=1,
                            locked_until=None,
                            updated_at=now,
                        )
                    )
            except IntegrityError:  # another request was first
                self._count(address_hash, now)
            self._forget_the_oldest()
        row = self._session.execute(
            select(UnknownSignInRecord.failed_attempts, UnknownSignInRecord.locked_until).where(
                UnknownSignInRecord.address_hash == address_hash
            )
        ).one()
        return row.failed_attempts, row.locked_until

    def lock(self, address_hash: str, until: datetime) -> None:
        self._session.execute(
            update(UnknownSignInRecord)
            .where(UnknownSignInRecord.address_hash == address_hash)
            .values(locked_until=until)
            .execution_options(synchronize_session=False)
        )

    def _count(self, address_hash: str, now: datetime) -> bool:
        record = UnknownSignInRecord
        result = self._session.execute(
            update(record)
            .where(record.address_hash == address_hash)
            .values(
                updated_at=now,
                **_one_more_attempt(record.failed_attempts, record.locked_until, now),
            )
            .execution_options(synchronize_session=False)
        )
        return int(result.rowcount) == 1  # type: ignore[attr-defined]

    def _forget_the_oldest(self) -> None:
        """Whoever tries many addresses must not fill the database."""
        one_too_many = self._session.scalar(
            select(UnknownSignInRecord.updated_at)
            .order_by(UnknownSignInRecord.updated_at.desc())
            .offset(MAX_UNKNOWN)
            .limit(1)
        )
        if one_too_many is not None:
            self._session.execute(
                delete(UnknownSignInRecord)
                .where(UnknownSignInRecord.updated_at <= one_too_many)
                .execution_options(synchronize_session=False)
            )


class AuthSessionRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, user_id: str, now: datetime, *, sso: bool = False) -> AuthSession:
        """A session has no tokens yet, so nothing can be done with it. While a sign-in waits for
        its second factor it stays like that, and is ended together with the user's others."""
        record = AuthSessionRecord(id=str(uuid4()), user_id=user_id, created_at=now, sso=sso)
        self._session.add(record)
        self._session.flush()
        return _session_from(record)

    def forget_unfinished(self, user_id: str, before: datetime) -> None:
        """Delete this user's sessions that never started: their challenge has run out."""
        self._session.execute(
            delete(AuthSessionRecord)
            .where(
                AuthSessionRecord.user_id == user_id,
                AuthSessionRecord.created_at < before,
                ~exists().where(RefreshTokenRecord.session_id == AuthSessionRecord.id),
            )
            .execution_options(synchronize_session=False)
        )

    def begin(self, session_id: str, now: datetime) -> bool:
        """The second factor was given: the session starts now. False if it was ended meanwhile,
        or started already. One UPDATE, so one challenge can never start it twice."""
        result = self._session.execute(
            update(AuthSessionRecord)
            .where(
                AuthSessionRecord.id == session_id,
                AuthSessionRecord.revoked_at.is_(None),
                ~exists().where(RefreshTokenRecord.session_id == AuthSessionRecord.id),
            )
            .values(created_at=now)
            .execution_options(synchronize_session=False)
        )
        self._session.expire_all()
        return int(result.rowcount) == 1  # type: ignore[attr-defined]

    def get(self, session_id: str) -> AuthSession | None:
        record = self._session.get(AuthSessionRecord, session_id)
        return None if record is None else _session_from(record)

    def revoke_all_for_user(self, user_id: str, now: datetime) -> None:
        """End every login session of a user (their refresh tokens stop working with them)."""
        self._session.execute(
            update(AuthSessionRecord)
            .where(AuthSessionRecord.user_id == user_id, AuthSessionRecord.revoked_at.is_(None))
            .values(revoked_at=now)
        )

    def revoke_others(self, user_id: str, keep_session_id: str, now: datetime) -> None:
        self._session.execute(
            update(AuthSessionRecord)
            .where(
                AuthSessionRecord.user_id == user_id,
                AuthSessionRecord.id != keep_session_id,
                AuthSessionRecord.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )

    def active_for_user(self, user_id: str, now: datetime) -> list[AuthSession]:
        """The sessions that were not ended and can still be refreshed. One that waits for its
        second factor has no token, so it is not among them."""
        records = self._session.scalars(
            select(AuthSessionRecord)
            .where(
                AuthSessionRecord.user_id == user_id,
                AuthSessionRecord.revoked_at.is_(None),
                exists().where(
                    RefreshTokenRecord.session_id == AuthSessionRecord.id,
                    RefreshTokenRecord.used_at.is_(None),
                    RefreshTokenRecord.expires_at > now,
                ),
            )
            .order_by(AuthSessionRecord.created_at.desc(), AuthSessionRecord.id)
        )
        return [_session_from(record) for record in records]

    def revoke_one_of_user(self, user_id: str, session_id: str, now: datetime) -> bool:
        """End one of this user's own sessions. False if there is no such live session."""
        result = self._session.execute(
            update(AuthSessionRecord)
            .where(
                AuthSessionRecord.id == session_id,
                AuthSessionRecord.user_id == user_id,
                AuthSessionRecord.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        return int(result.rowcount) == 1  # type: ignore[attr-defined]

    def revoke(self, session_id: str, now: datetime) -> None:
        self._session.execute(
            update(AuthSessionRecord)
            .where(AuthSessionRecord.id == session_id, AuthSessionRecord.revoked_at.is_(None))
            .values(revoked_at=now)
        )

    def add_refresh_token(
        self, session_id: str, token_hash: str, now: datetime, expires_at: datetime
    ) -> None:
        self._session.add(
            RefreshTokenRecord(
                id=str(uuid4()),
                session_id=session_id,
                token_hash=token_hash,
                created_at=now,
                expires_at=expires_at,
            )
        )
        self._session.flush()

    def get_refresh_token(self, token_hash: str) -> StoredRefreshToken | None:
        record = self._session.scalars(
            select(RefreshTokenRecord).where(RefreshTokenRecord.token_hash == token_hash)
        ).first()
        if record is None:
            return None
        return StoredRefreshToken(
            id=record.id,
            session_id=record.session_id,
            expires_at=record.expires_at,
            used_at=record.used_at,
        )

    def mark_refresh_token_used(self, token_id: str, now: datetime) -> bool:
        """Mark a token used. Returns False if it was already used (a parallel or replayed call)."""
        result = self._session.execute(
            update(RefreshTokenRecord)
            .where(RefreshTokenRecord.id == token_id, RefreshTokenRecord.used_at.is_(None))
            .values(used_at=now)
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]


@dataclass(frozen=True)
class StoredMfa:
    secret_encrypted: str
    confirmed: bool
    last_step: int | None


class UserMfaRepository:
    """Authenticator-app secrets and recovery codes (FND-13). Never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, user_id: str) -> StoredMfa | None:
        record = self._session.get(UserMfaRecord, user_id)
        if record is None:
            return None
        return StoredMfa(
            secret_encrypted=record.secret_encrypted,
            confirmed=record.confirmed_at is not None,
            last_step=record.last_step,
        )

    def save_pending(self, user_id: str, sealed_secret: str, code_hashes: list[str]) -> None:
        """Replace whatever setup is waiting (or an old, unconfirmed one) with a new one."""
        self._clear(user_id)
        now = datetime.now(UTC)
        self._session.add(
            UserMfaRecord(user_id=user_id, secret_encrypted=sealed_secret, created_at=now)
        )
        self._session.add_all(
            RecoveryCodeRecord(id=str(uuid4()), user_id=user_id, code_hash=h) for h in code_hashes
        )
        self._session.flush()

    def activate(self, user_id: str, step: int, now: datetime) -> bool:
        """Turn MFA on after a correct code. False if it was already on or never set up."""
        result = self._session.execute(
            update(UserMfaRecord)
            .where(UserMfaRecord.user_id == user_id, UserMfaRecord.confirmed_at.is_(None))
            .values(confirmed_at=now, last_step=step)
        )
        if int(result.rowcount) != 1:  # type: ignore[attr-defined]
            return False
        self._session.execute(
            update(UserRecord).where(UserRecord.id == user_id).values(mfa_enabled=True)
        )
        return True

    def advance_step(self, user_id: str, step: int) -> bool:
        """Record a used time step. One UPDATE, so two requests with the same code cannot both
        win: the second finds the step already taken."""
        result = self._session.execute(
            update(UserMfaRecord)
            .where(
                UserMfaRecord.user_id == user_id,
                UserMfaRecord.confirmed_at.is_not(None),
                (UserMfaRecord.last_step.is_(None)) | (UserMfaRecord.last_step < step),
            )
            .values(last_step=step)
        )
        return int(result.rowcount) == 1  # type: ignore[attr-defined]

    def use_recovery_code(self, user_id: str, code_hash: str, now: datetime) -> bool:
        result = self._session.execute(
            update(RecoveryCodeRecord)
            .where(
                RecoveryCodeRecord.user_id == user_id,
                RecoveryCodeRecord.code_hash == code_hash,
                RecoveryCodeRecord.used_at.is_(None),
            )
            .values(used_at=now)
        )
        return int(result.rowcount) == 1  # type: ignore[attr-defined]

    def remove(self, user_id: str) -> None:
        """Take MFA away from a user (an admin reset)."""
        self._clear(user_id)
        self._session.execute(
            update(UserRecord).where(UserRecord.id == user_id).values(mfa_enabled=False)
        )

    def _clear(self, user_id: str) -> None:
        self._session.execute(
            delete(RecoveryCodeRecord).where(RecoveryCodeRecord.user_id == user_id)
        )
        self._session.execute(delete(UserMfaRecord).where(UserMfaRecord.user_id == user_id))
