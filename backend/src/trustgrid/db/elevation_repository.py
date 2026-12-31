"""Persistence for temporary privileged access (IDN-14). It never commits.

What a request's status is depends on the time: one whose end has passed is over, whether or not
the expirer has been there. So every read goes through `_status`, never through the column alone.
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import ColumnElement, and_, case, delete, func, or_, select
from sqlalchemy.orm import Session

from trustgrid.db.models import ElevationRecord, IdentityRecord, RoleGrantRecord

STATUSES = ("pending", "active", "rejected", "expired", "revoked")


def _status(now: datetime) -> ColumnElement[str]:
    active = ElevationRecord.status == "active"
    return case(
        (and_(active, ElevationRecord.expires_at <= now), "expired"),
        # The account was deleted, and the role with it.
        (and_(active, ElevationRecord.identity_id.is_(None)), "revoked"),
        else_=ElevationRecord.status,
    )


def _over(now: datetime) -> ColumnElement[bool]:
    return and_(
        ElevationRecord.status == "active",
        or_(ElevationRecord.expires_at <= now, ElevationRecord.identity_id.is_(None)),
    )


@dataclass(frozen=True)
class ElevationPage:
    items: list[tuple[ElevationRecord, str]]  # with its status at that moment
    total: int
    by_status: dict[str, int]


class ElevationRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, elevation: ElevationRecord) -> None:
        self._session.add(elevation)
        self._session.flush()

    def organization_of(self, elevation_id: str) -> str | None:
        return self._session.scalar(
            select(ElevationRecord.organization_id).where(ElevationRecord.id == elevation_id)
        )

    def get(self, elevation_id: str) -> ElevationRecord | None:
        """As it is in the database now, whatever this session read before."""
        return self._session.scalar(
            select(ElevationRecord)
            .where(ElevationRecord.id == elevation_id)
            .execution_options(populate_existing=True)
        )

    def waiting_for(self, identity_id: str) -> list[ElevationRecord]:
        return list(
            self._session.scalars(
                select(ElevationRecord).where(
                    ElevationRecord.identity_id == identity_id, ElevationRecord.status == "pending"
                )
            )
        )

    def search(
        self, now: datetime, *, status: str | None, offset: int, limit: int
    ) -> ElevationPage:
        """Newest first. The numbers per status always count every request."""
        found = _status(now)
        # Without a named table the organization's filter has nothing to attach to (db/tenancy.py).
        rows = self._session.execute(
            select(found, func.count()).select_from(ElevationRecord).group_by(found)
        )
        counts = {row[0]: row[1] for row in rows}
        statement = select(ElevationRecord, found)
        if status is not None:
            statement = statement.where(found == status)
        items = self._session.execute(
            statement.order_by(ElevationRecord.requested_at.desc(), ElevationRecord.id)
            .offset(offset)
            .limit(limit)
        )
        return ElevationPage(
            [(row[0], row[1]) for row in items],
            sum(counts.values()) if status is None else counts.get(status, 0),
            {name: counts[name] for name in STATUSES if name in counts},
        )

    # What is over -------------------------------------------------------------------------------
    def organizations_with_ended(self, now: datetime) -> list[str]:
        return list(
            self._session.scalars(
                select(ElevationRecord.organization_id)
                .where(_over(now))
                .distinct()
                .order_by(ElevationRecord.organization_id)
            )
        )

    def ended(self, organization_id: str, now: datetime) -> list[ElevationRecord]:
        return list(
            self._session.scalars(
                select(ElevationRecord)
                .where(ElevationRecord.organization_id == organization_id, _over(now))
                .order_by(ElevationRecord.expires_at, ElevationRecord.id)
                .execution_options(populate_existing=True)
            )
        )

    def grants_since(self, identity_id: str, moment: datetime) -> list[RoleGrantRecord]:
        """The roles of an account that were stored at that moment or later."""
        return list(
            self._session.scalars(
                select(RoleGrantRecord)
                .where(
                    RoleGrantRecord.identity_id == identity_id,
                    RoleGrantRecord.created_at >= moment,
                )
                .execution_options(populate_existing=True)
            )
        )

    def remove_grant(self, grant_id: str) -> bool:
        """Take away one role, and say whether it was still there."""
        result = self._session.execute(
            delete(RoleGrantRecord).where(RoleGrantRecord.id == grant_id),
            execution_options={"synchronize_session": False},
        )
        return bool(getattr(result, "rowcount", 0))

    def purge(self, *, synthetic: bool, source: str | None) -> None:
        """Remove the requests about the accounts of a dataset that is being deleted (FND-11): they
        name a person and say why. Call it before the identities go, since a request no longer
        knows its account after that. The audit log keeps who asked and who decided."""
        if synthetic:
            which = ElevationRecord.synthetic.is_(True)
        else:
            mine = select(IdentityRecord.id).where(
                IdentityRecord.source == source, IdentityRecord.synthetic.is_(False)
            )
            which = ElevationRecord.identity_id.in_(mine)
        self._session.execute(
            delete(ElevationRecord).where(which), execution_options={"synchronize_session": False}
        )
