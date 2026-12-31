"""Persistence for collectors, their runs, and what the events say about each source (TEL-12,
TEL-17). Like the other repositories, it never commits."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import CursorResult, delete, func, or_, select, update
from sqlalchemy.orm import Session

from trustgrid.core.errors import ConflictError
from trustgrid.db.models import (
    CollectorRecord,
    CollectorRunRecord,
    EventRecord,
    OrganizationRecord,
)
from trustgrid.schemas.collector import Collector, CollectorRun, RunStatus

KEEP_RUNS = 200  # per collector


def _collector(row: CollectorRecord) -> Collector:
    names = set(Collector.model_fields) - {"has_credential"}
    return Collector(
        **{name: getattr(row, name) for name in names},
        has_credential=row.credential_sealed is not None,
    )


def _run(row: CollectorRunRecord) -> CollectorRun:
    return CollectorRun(**{name: getattr(row, name) for name in CollectorRun.model_fields})


@dataclass(frozen=True)
class SourceUse:
    organization_id: str
    source_id: str
    source_type: str
    events: int
    last_event_at: datetime
    days: tuple[date, ...]  # the recent days that have events


class CollectorRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, collector: Collector, credential_sealed: str | None) -> Collector:
        self._refuse_same_source(collector)
        now = datetime.now(UTC)
        values = collector.model_dump(exclude={"has_credential", "created_at"})
        row = CollectorRecord(
            **values, credential_sealed=credential_sealed, created_at=now, updated_at=now
        )
        self._session.add(row)
        self._session.flush()
        return _collector(row)

    def _refuse_same_source(self, collector: Collector) -> None:
        """Two collectors writing one source would hide each other's silence."""
        clash = self._session.scalar(
            select(CollectorRecord.id).where(
                CollectorRecord.organization_id == collector.organization_id,
                CollectorRecord.source_id == collector.source_id,
            )
        )
        if clash is not None:
            raise ConflictError("Another collector already uses this source name")

    def _row(self, collector_id: str) -> CollectorRecord | None:
        return self._session.scalars(
            select(CollectorRecord).where(CollectorRecord.id == collector_id)
        ).first()

    def get(self, collector_id: str) -> Collector | None:
        row = self._row(collector_id)
        return None if row is None else _collector(row)

    def credential_of(self, collector_id: str) -> str | None:
        """The encrypted credential. Only the engine needs it."""
        row = self._row(collector_id)
        return None if row is None else row.credential_sealed

    def list_all(self) -> list[Collector]:
        rows = self._session.scalars(
            select(CollectorRecord).order_by(func.lower(CollectorRecord.name), CollectorRecord.id)
        )
        return [_collector(row) for row in rows]

    def change(self, collector_id: str, values: Mapping[str, Any]) -> None:
        self._session.execute(
            update(CollectorRecord)
            .where(CollectorRecord.id == collector_id)
            .values(**values, updated_at=datetime.now(UTC))
        )

    def delete(self, collector_id: str) -> None:
        self._session.execute(
            delete(CollectorRunRecord).where(CollectorRunRecord.collector_id == collector_id)
        )
        self._session.execute(delete(CollectorRecord).where(CollectorRecord.id == collector_id))

    # Running ------------------------------------------------------------------------------------
    def due(self, now: datetime) -> list[str]:
        """The collectors whose turn it is, longest waiting first. Those of an organization that
        was switched off stay still."""
        return list(
            self._session.scalars(
                select(CollectorRecord.id)
                .join(OrganizationRecord, OrganizationRecord.id == CollectorRecord.organization_id)
                .where(
                    CollectorRecord.enabled.is_(True),
                    OrganizationRecord.active.is_(True),
                    CollectorRecord.next_run_at <= now,
                    or_(CollectorRecord.lease_until.is_(None), CollectorRecord.lease_until <= now),
                )
                .order_by(CollectorRecord.next_run_at)
            )
        )

    def claim(self, collector_id: str, now: datetime, until: datetime) -> bool:
        """Take the collector for one run. One UPDATE, so two processes cannot both have it."""
        result: CursorResult[Any] = self._session.execute(  # type: ignore[assignment]
            update(CollectorRecord)
            .where(
                CollectorRecord.id == collector_id,
                or_(CollectorRecord.lease_until.is_(None), CollectorRecord.lease_until <= now),
            )
            .values(lease_until=until)
            .execution_options(synchronize_session=False)
        )
        return result.rowcount == 1

    def add_run(self, run: CollectorRun, organization_id: str) -> None:
        self._session.add(CollectorRunRecord(**run.model_dump(), organization_id=organization_id))
        self._session.flush()

    def finish_run(self, run: CollectorRun) -> None:
        self._session.execute(
            update(CollectorRunRecord)
            .where(CollectorRunRecord.id == run.id)
            .values(**run.model_dump(exclude={"id"}))
        )

    def close_interrupted(self, collector_id: str, now: datetime) -> None:
        """A run still open when its collector is claimed again died with its process."""
        self._session.execute(
            update(CollectorRunRecord)
            .where(
                CollectorRunRecord.collector_id == collector_id,
                CollectorRunRecord.status == RunStatus.RUNNING.value,
            )
            .values(
                status=RunStatus.FAILED.value,
                finished_at=now,
                error_code="interrupted",
                error="The run was cut off. What it had saved is kept and the rest is read again",
            )
        )

    def drop_old_runs(self, collector_id: str) -> None:
        keep = (
            select(CollectorRunRecord.id)
            .where(CollectorRunRecord.collector_id == collector_id)
            .order_by(CollectorRunRecord.started_at.desc())
            .limit(KEEP_RUNS)
        )
        self._session.execute(
            delete(CollectorRunRecord)
            .where(
                CollectorRunRecord.collector_id == collector_id,
                CollectorRunRecord.id.not_in(keep),
            )
            .execution_options(synchronize_session=False)
        )

    def runs(self, collector_id: str, limit: int) -> list[CollectorRun]:
        rows = self._session.scalars(
            select(CollectorRunRecord)
            .where(CollectorRunRecord.collector_id == collector_id)
            .order_by(CollectorRunRecord.started_at.desc(), CollectorRunRecord.id)
            .limit(limit)
        )
        return [_run(row) for row in rows]

    # What the events say ------------------------------------------------------------------------
    def sources(self, now: datetime, recent_days: int = 60) -> list[SourceUse]:
        """Every source that has events, with the recent days on which it had some."""
        totals = self._session.execute(
            select(
                EventRecord.organization_id,
                EventRecord.source_id,
                func.min(EventRecord.source_type),
                func.count(),
                func.max(EventRecord.ts),
            )
            .group_by(EventRecord.organization_id, EventRecord.source_id)
            .order_by(EventRecord.source_id, EventRecord.organization_id)
        )
        day = func.date(EventRecord.ts)
        days: dict[tuple[str, str], list[date]] = {}
        for org, source, when in self._session.execute(
            select(EventRecord.organization_id, EventRecord.source_id, day)
            .where(EventRecord.ts >= now - timedelta(days=recent_days))
            .group_by(EventRecord.organization_id, EventRecord.source_id, day)
        ):
            days.setdefault((org, source), []).append(date.fromisoformat(str(when)))
        return [
            SourceUse(org, source, kind, n, last, tuple(sorted(days.get((org, source), []))))
            for org, source, kind, n, last in totals
        ]
