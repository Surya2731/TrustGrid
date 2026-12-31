"""Persistence for organizations (FND-15). Like the other repositories, it never commits."""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import case, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgrid.core.errors import ConflictError
from trustgrid.db.models import (
    CollectorRecord,
    EventRecord,
    IdentityRecord,
    OrganizationRecord,
    UserRecord,
)
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role


def _from(record: OrganizationRecord) -> Organization:
    return Organization(
        id=record.id, name=record.name, active=record.active, created_at=record.created_at
    )


@dataclass(frozen=True)
class OrganizationUse:
    """What one organization has, for the platform console (FND-19)."""

    organization: Organization
    identities: int
    enterprise_users: int
    customer_users: int
    events: int
    last_event_at: datetime | None
    collectors: int
    collectors_failing: int


class OrganizationRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, organization_id: str) -> Organization | None:
        record = self._session.get(OrganizationRecord, organization_id)
        return None if record is None else _from(record)

    def ids(self, limit: int = 2) -> list[str]:
        """Up to `limit` organization ids: enough to tell whether there is more than one."""
        return list(self._session.scalars(select(OrganizationRecord.id).limit(limit)))

    def list_with_counts(self) -> list[tuple[Organization, int]]:
        """Every organization with the number of identities it holds, ordered by name. Counted
        across organizations, so call this from a session that is not scoped."""
        rows = self._session.execute(
            select(IdentityRecord.organization_id, func.count()).group_by(
                IdentityRecord.organization_id
            )
        )
        counts: dict[str, int] = dict(rows.tuples().all())
        records = self._session.scalars(
            select(OrganizationRecord).order_by(func.lower(OrganizationRecord.name))
        )
        return [(_from(r), counts.get(r.id, 0)) for r in records]

    def overview(self) -> list[OrganizationUse]:
        """Every organization with its active users and events. Like list_with_counts, only for a
        session that is not scoped."""
        users: dict[tuple[str | None, str], int] = {
            (org, role): n
            for org, role, n in self._session.execute(
                select(UserRecord.organization_id, UserRecord.role, func.count())
                .where(UserRecord.is_active.is_(True))
                .group_by(UserRecord.organization_id, UserRecord.role)
            )
        }
        events = {
            org: (n, last)
            for org, n, last in self._session.execute(
                select(
                    EventRecord.organization_id, func.count(), func.max(EventRecord.ts)
                ).group_by(EventRecord.organization_id)
            )
        }
        collectors = {
            org: (n, failing or 0)
            for org, n, failing in self._session.execute(
                select(
                    CollectorRecord.organization_id,
                    func.count(),
                    func.sum(case((CollectorRecord.failures > 0, 1), else_=0)),
                )
                .where(CollectorRecord.enabled.is_(True))
                .group_by(CollectorRecord.organization_id)
            )
        }
        return [
            OrganizationUse(
                organization=o,
                identities=n,
                enterprise_users=users.get((o.id, Role.ENTERPRISE.value), 0),
                customer_users=users.get((o.id, Role.CUSTOMER.value), 0),
                events=events.get(o.id, (0, None))[0],
                last_event_at=events.get(o.id, (0, None))[1],
                collectors=collectors.get(o.id, (0, 0))[0],
                collectors_failing=collectors.get(o.id, (0, 0))[1],
            )
            for o, n in self.list_with_counts()
        ]

    def staff_count(self) -> int:
        """Active platform accounts: the ones that belong to no organization."""
        return (
            self._session.scalar(
                select(func.count())
                .select_from(UserRecord)
                .where(UserRecord.is_active.is_(True), UserRecord.organization_id.is_(None))
            )
            or 0
        )

    def identity_count(self, organization_id: str) -> int:
        return (
            self._session.scalar(
                select(func.count())
                .select_from(IdentityRecord)
                .where(IdentityRecord.organization_id == organization_id)
            )
            or 0
        )

    def add(self, organization: Organization) -> Organization:
        self._refuse_duplicate_name(organization.name, organization.id)
        now = datetime.now(UTC)
        record = OrganizationRecord(
            id=organization.id,
            name=organization.name,
            active=organization.active,
            created_at=now,
            updated_at=now,
        )
        self._session.add(record)
        self._flush()
        return _from(record)

    def update(
        self, organization_id: str, *, name: str | None, active: bool | None
    ) -> Organization | None:
        record = self._session.get(OrganizationRecord, organization_id)
        if record is None:
            return None
        if name is not None:
            self._refuse_duplicate_name(name, organization_id)
            record.name = name
        if active is not None:
            record.active = active
        record.updated_at = datetime.now(UTC)
        self._flush()
        return _from(record)

    def _refuse_duplicate_name(self, name: str, own_id: str) -> None:
        clash = self._session.scalar(
            select(OrganizationRecord.id).where(
                func.lower(OrganizationRecord.name) == name.lower(),
                OrganizationRecord.id != own_id,
            )
        )
        if clash is not None:
            raise ConflictError("An organization with this name already exists")

    def _flush(self) -> None:
        try:
            self._session.flush()
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("An organization with this name already exists") from None
