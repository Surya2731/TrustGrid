"""What the guided demo needs to know about its organization before it removes anything (UI-14).

The tables are taken from the models, not listed here, so a table that is added later is looked at
too. Never commits.
"""

from collections.abc import Collection

from sqlalchemy import Table, delete, func, select
from sqlalchemy.orm import Session

from trustgrid.db.base import Base
from trustgrid.db.models import (
    EventRecord,
    LiveConnectionRecord,
    OrganizationRecord,
    VerificationRecord,
)

_OWNER = "organizations.id"
_IDENTITY = "identities.id"


def _pointing_at(target: str) -> list[tuple[Table, str]]:
    return [
        (table, key.parent.name)
        for table in Base.metadata.sorted_tables
        for key in table.foreign_keys
        if key.target_fullname == target
    ]


class GuidedRepository:
    def __init__(self, session: Session, organization_id: str) -> None:
        self._session = session
        self._id = organization_id

    def name_taken(self, name: str) -> bool:
        """Whether another organization has the name."""
        return (
            self._session.scalar(
                select(OrganizationRecord.id).where(
                    func.lower(OrganizationRecord.name) == name.lower(),
                    OrganizationRecord.id != self._id,
                )
            )
            is not None
        )

    def not_generated(self) -> list[str]:
        """The tables with something in the organization that the generator did not make. A live
        connection is always somebody's own. A check (RSP-08) is left out: it is about a name the
        demo shows, or any other, and a reset removes it."""
        found = []
        for table, column in _pointing_at(_OWNER):
            if table.name == VerificationRecord.__tablename__:
                continue
            mine = select(table.c[column]).where(table.c[column] == self._id).limit(1)
            if table.name == LiveConnectionRecord.__tablename__:
                query = mine
            elif "synthetic" in table.c:
                query = mine.where(table.c.synthetic.is_(False))
            else:
                continue
            if self._session.execute(query).first() is not None:
                found.append(table.name)
        identities = Base.metadata.tables["identities"]
        for table, column in _pointing_at(_IDENTITY):
            if "organization_id" in table.c or "synthetic" not in table.c:
                continue
            query = (
                select(table.c[column])
                .join(identities, identities.c.id == table.c[column])
                .where(identities.c.organization_id == self._id, table.c.synthetic.is_(False))
                .limit(1)
            )
            if self._session.execute(query).first() is not None:
                found.append(table.name)
        return sorted(set(found))

    def still_used_by(self) -> list[str]:
        """The tables that have any row of the organization."""
        return sorted(
            {
                table.name
                for table, column in _pointing_at(_OWNER)
                if self._session.execute(
                    select(table.c[column]).where(table.c[column] == self._id).limit(1)
                ).first()
                is not None
            }
        )

    def stored_events(self, event_ids: Collection[str]) -> set[str]:
        return set(
            self._session.scalars(
                select(EventRecord.id).where(
                    EventRecord.id.in_(event_ids), EventRecord.organization_id == self._id
                )
            )
        )

    def delete_verifications(self) -> None:
        """All of them, whoever they are about."""
        self._session.execute(
            delete(VerificationRecord).where(VerificationRecord.organization_id == self._id)
        )

    def remove_organization(self) -> None:
        self._session.execute(delete(OrganizationRecord).where(OrganizationRecord.id == self._id))
