"""The reference lists the rules compare against (TEL-05). SQL only; it never commits.

Every query is limited to the session's organization by db/tenancy.py. An unscoped session (staff
looking at everybody) reads the entries of all of them: scope it before judging an event, or an
approval in one organization would cover another's.
"""

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import delete, exists, select
from sqlalchemy.orm import Session

from trustgrid.db.models import InfraAssetRecord, ReferenceEntryRecord
from trustgrid.db.tenancy import organization_for_insert


class ReferenceRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def entries(self, list_name: str) -> list[ReferenceEntryRecord]:
        return list(
            self._session.scalars(
                select(ReferenceEntryRecord)
                .where(ReferenceEntryRecord.list_name == list_name)
                .order_by(ReferenceEntryRecord.value, ReferenceEntryRecord.id)
            )
        )

    def all(self) -> list[ReferenceEntryRecord]:
        return list(
            self._session.scalars(
                select(ReferenceEntryRecord).order_by(
                    ReferenceEntryRecord.list_name,
                    ReferenceEntryRecord.value,
                    ReferenceEntryRecord.created_at,
                    ReferenceEntryRecord.id,
                )
            )
        )

    def has(
        self,
        list_name: str,
        value: str,
        scope: str | None,
        starts_at: datetime | None,
        ends_at: datetime | None,
    ) -> bool:
        """Whether the organization that would get it has this very entry. The same value for
        another device or another time is another entry."""
        r = ReferenceEntryRecord
        found = self._session.scalar(
            select(
                exists().where(
                    r.organization_id == organization_for_insert(self._session),
                    r.list_name == list_name,
                    r.value == value,
                    r.scope == scope,  # None compares as IS NULL
                    r.starts_at == starts_at,
                    r.ends_at == ends_at,
                )
            )
        )
        return bool(found)

    def add(
        self,
        list_name: str,
        value: str,
        *,
        scope: str | None = None,
        starts_at: datetime | None = None,
        ends_at: datetime | None = None,
        note: str | None = None,
        created_by: str | None = None,
        synthetic: bool = False,
        created_at: datetime | None = None,
    ) -> ReferenceEntryRecord:
        """`value` and `scope` as detect/lists.py cleaned them."""
        record = ReferenceEntryRecord(
            id=str(uuid4()),
            organization_id=organization_for_insert(self._session),
            list_name=list_name,
            value=value,
            scope=scope,
            starts_at=starts_at,
            ends_at=ends_at,
            note=note,
            created_by=created_by,
            synthetic=synthetic,
            created_at=created_at or datetime.now(UTC),
        )
        self._session.add(record)
        return record

    def one(self, list_name: str, entry_id: str) -> ReferenceEntryRecord | None:
        return self._session.scalar(
            select(ReferenceEntryRecord).where(
                ReferenceEntryRecord.id == entry_id, ReferenceEntryRecord.list_name == list_name
            )
        )

    def remove(self, entry_id: str) -> None:
        self._session.execute(
            delete(ReferenceEntryRecord).where(ReferenceEntryRecord.id == entry_id)
        )

    def infrastructure_names(self) -> list[str]:
        """Hypervisors, VPN and edge devices in the inventory (TRM-12)."""
        return list(self._session.scalars(select(InfraAssetRecord.name)))
