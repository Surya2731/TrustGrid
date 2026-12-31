"""Accounts that sign in through an identity provider (FND-16). Never commits."""

from datetime import UTC, datetime

from sqlalchemy import exists, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from trustgrid.db.auth_repository import UserRepository
from trustgrid.db.models import UserRecord
from trustgrid.schemas.user import Role, UserAccount


class SsoAccountRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def by_subject(self, subject: str) -> UserAccount | None:
        user_id = self._session.scalar(
            select(UserRecord.id).where(UserRecord.sso_subject == subject)
        )
        return UserRepository(self._session).get(user_id) if user_id else None

    def link(self, user_id: str, subject: str) -> bool:
        """Tie an account to one person at the provider. False if it is tied to somebody already,
        or this person has another account; then the transaction is rolled back."""
        try:
            result = self._session.execute(
                update(UserRecord)
                .where(UserRecord.id == user_id, UserRecord.sso_subject.is_(None))
                .values(sso_subject=subject, updated_at=datetime.now(UTC))
            )
        except IntegrityError:
            self._session.rollback()
            return False
        return int(result.rowcount) == 1  # type: ignore[attr-defined]

    def unlink(self, user_id: str) -> bool:
        """False if there was no link."""
        result = self._session.execute(
            update(UserRecord)
            .where(UserRecord.id == user_id, UserRecord.sso_subject.is_not(None))
            .values(sso_subject=None, updated_at=datetime.now(UTC))
        )
        return int(result.rowcount) == 1  # type: ignore[attr-defined]

    def set_role(self, user_id: str, role: Role) -> bool:
        """Give an active staff account the role its groups say. False, changing nothing, if that
        would leave no active administrator. It never touches the active state, so an account that
        is being disabled at this moment stays disabled."""
        condition = [
            UserRecord.id == user_id,
            UserRecord.is_active.is_(True),
            UserRecord.organization_id.is_(None),
        ]
        if role is not Role.ADMIN:
            other = aliased(UserRecord)
            condition.append(
                or_(
                    UserRecord.role != Role.ADMIN.value,
                    exists().where(
                        other.id != user_id,
                        other.role == Role.ADMIN.value,
                        other.is_active.is_(True),
                    ),
                )
            )
        result = self._session.execute(
            update(UserRecord)
            .where(*condition)
            .values(role=role.value, updated_at=datetime.now(UTC))
            .execution_options(synchronize_session=False)
        )
        self._session.expire_all()
        return int(result.rowcount) == 1  # type: ignore[attr-defined]
