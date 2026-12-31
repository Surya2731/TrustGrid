"""Persistence for second-channel checks (RSP-08). It never commits.

Like an elevation, a check runs out by the clock: every read goes through `_status`.
"""

from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import ColumnElement, and_, case, delete, exists, func, or_, select
from sqlalchemy.orm import Session

from trustgrid.db.models import IdentityRecord, VerificationRecord

STATUSES = ("pending", "verified", "failed", "expired", "used")


def _status(now: datetime, usable: Collection[str]) -> ColumnElement[str]:
    """Only what still allows something can run out. That somebody was checked stays true."""
    waiting = or_(
        VerificationRecord.status == "pending",
        and_(
            VerificationRecord.status == "verified",
            VerificationRecord.request_type.in_(sorted(usable)),
        ),
    )
    return case(
        (and_(waiting, VerificationRecord.expires_at <= now), "expired"),
        else_=VerificationRecord.status,
    )


@dataclass(frozen=True)
class VerificationPage:
    items: list[tuple[VerificationRecord, str]]  # with its status at that moment
    total: int
    by_status: dict[str, int]


class VerificationRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, verification: VerificationRecord) -> None:
        self._session.add(verification)
        self._session.flush()

    def organization_of(self, verification_id: str) -> str | None:
        return self._session.scalar(
            select(VerificationRecord.organization_id).where(
                VerificationRecord.id == verification_id
            )
        )

    def get(self, verification_id: str) -> VerificationRecord | None:
        """As it is in the database now, whatever this session read before."""
        return self._session.scalar(
            select(VerificationRecord)
            .where(VerificationRecord.id == verification_id)
            .execution_options(populate_existing=True)
        )

    def search(
        self,
        now: datetime,
        usable: Collection[str],
        *,
        status: str | None,
        offset: int,
        limit: int,
    ) -> VerificationPage:
        """Newest first. The numbers per status always count every check."""
        found = _status(now, usable)
        # Without a named table the organization's filter has nothing to attach to (db/tenancy.py).
        rows = self._session.execute(
            select(found, func.count()).select_from(VerificationRecord).group_by(found)
        )
        counts = {row[0]: row[1] for row in rows}
        statement = select(VerificationRecord, found)
        if status is not None:
            statement = statement.where(found == status)
        items = self._session.execute(
            statement.order_by(VerificationRecord.created_at.desc(), VerificationRecord.id)
            .offset(offset)
            .limit(limit)
        )
        return VerificationPage(
            [(row[0], row[1]) for row in items],
            sum(counts.values()) if status is None else counts.get(status, 0),
            {name: counts[name] for name in STATUSES if name in counts},
        )

    def is_about_generated_data(self, organization_id: str, subject: str) -> bool:
        return bool(
            self._session.scalar(
                select(func.count())
                .select_from(IdentityRecord)
                .where(
                    IdentityRecord.organization_id == organization_id,
                    or_(
                        func.lower(IdentityRecord.external_id) == subject.lower(),
                        func.lower(IdentityRecord.name) == subject.lower(),
                    ),
                    IdentityRecord.synthetic.is_(True),
                )
            )
        )

    def purge(self, *, synthetic: bool, source: str | None) -> None:
        """Remove the checks about the people of a dataset that is being deleted (FND-11), known by
        their login or their name. Call it before the identities go."""
        if synthetic:
            which: ColumnElement[bool] = VerificationRecord.synthetic.is_(True)
        else:
            subject = func.lower(VerificationRecord.subject)
            which = exists().where(
                IdentityRecord.organization_id == VerificationRecord.organization_id,
                IdentityRecord.source == source,
                IdentityRecord.synthetic.is_(False),
                or_(
                    func.lower(IdentityRecord.external_id) == subject,
                    func.lower(IdentityRecord.name) == subject,
                ),
            )
        self._session.execute(
            delete(VerificationRecord).where(which),
            execution_options={"synchronize_session": False},
        )
