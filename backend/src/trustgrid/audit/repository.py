"""Reading the audit log (FND-06). There is no write here on purpose: entries are added by
audit.recorder.record, and nothing changes or deletes one."""

from collections.abc import Iterator
from datetime import datetime

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from trustgrid.audit.entry import AuditEntry, StoredEntry
from trustgrid.db.models import AuditRecord


def _entry(row: AuditRecord) -> AuditEntry:
    return AuditEntry(
        id=row.id,
        occurred_at=row.occurred_at,
        organization_id=row.organization_id,
        actor_id=row.actor_id,
        actor_email=row.actor_email,
        actor_role=row.actor_role,
        action=row.action,
        target_type=row.target_type,
        target_id=row.target_id,
        before=row.before,
        after=row.after,
        request_id=row.request_id,
    )


class AuditReader:
    def __init__(self, session: Session) -> None:
        self._session = session

    def search(
        self,
        *,
        organization_id: str | None,
        actor: str | None,
        action: str | None,
        target_type: str | None,
        target_id: str | None,
        since: datetime | None,
        until: datetime | None,
        limit: int,
        offset: int,
    ) -> tuple[list[AuditRecord], int]:
        """Newest first. With an organization, only that organization's entries; without one,
        all of them, including those that belong to no organization (users, sign-ins)."""
        where = []
        if organization_id is not None:
            where.append(AuditRecord.organization_id == organization_id)
        if actor:
            where.append(
                or_(
                    func.lower(AuditRecord.actor_email) == actor.lower(),
                    AuditRecord.actor_id == actor,
                )
            )
        if action:
            where.append(AuditRecord.action.startswith(action, autoescape=True))
        if target_type:
            where.append(AuditRecord.target_type == target_type)
        if target_id:
            where.append(AuditRecord.target_id == target_id)
        if since is not None:
            where.append(AuditRecord.occurred_at >= since)
        if until is not None:
            where.append(AuditRecord.occurred_at <= until)
        total = self._session.scalar(select(func.count()).select_from(AuditRecord).where(*where))
        rows = self._session.scalars(
            select(AuditRecord)
            .where(*where)
            .order_by(AuditRecord.seq.desc())
            .limit(limit)
            .offset(offset)
        ).all()
        return list(rows), total or 0

    def in_order(self) -> Iterator[StoredEntry]:
        """Every entry, oldest first, for checking the log."""
        query = select(AuditRecord).order_by(AuditRecord.seq).execution_options(yield_per=500)
        for row in self._session.scalars(query):
            yield StoredEntry(row.seq, _entry(row), row.hash)
