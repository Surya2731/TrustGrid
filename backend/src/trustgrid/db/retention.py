"""Per-organization data retention policies and scheduled expiration purge (FND-26).

Security & compliance invariants:
  * Every delete statement is strictly scoped to one ``organization_id`` (and protected by PG RLS).
  * The tamper-evident ``audit_log`` is NEVER modified or purged by retention policies (FND-06).
  * Open or actively investigated incidents are never deleted; only closed/resolved incidents age
    out once past ``incidents_days``.
  * Audit records and ``last_deleted`` store only row counts, never deleted field values.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from trustgrid.core.logging import get_logger
from trustgrid.db.models import (
    AlertRecord,
    BackgroundJobRecord,
    EventRecord,
    IncidentRecord,
    QuarantineRecord,
    RawLogObjectRecord,
    RetentionPolicyRecord,
)
from trustgrid.db.tenancy import scope_session

log = get_logger("trustgrid.db.retention")

RETENTION_JOB_KIND = "retention_enforce"
_CLOSED_INCIDENT_STATUSES = ("closed", "resolved")
_FINISHED_JOB_STATUSES = ("done", "failed")


@dataclass(frozen=True)
class RetentionPolicy:
    organization_id: str
    events_days: int | None = None
    alerts_days: int | None = None
    incidents_days: int | None = None
    quarantine_days: int | None = None
    jobs_days: int | None = None
    enabled: bool = False
    last_run_at: datetime | None = None
    last_deleted: dict[str, int] | None = None
    updated_by: str | None = None
    updated_at: datetime | None = None

    def as_audit_dict(self) -> dict[str, object]:
        return {
            "events_days": self.events_days,
            "alerts_days": self.alerts_days,
            "incidents_days": self.incidents_days,
            "quarantine_days": self.quarantine_days,
            "jobs_days": self.jobs_days,
            "enabled": self.enabled,
        }


@dataclass(frozen=True)
class RetentionRunSummary:
    organization_id: str
    events_deleted: int
    alerts_deleted: int
    incidents_deleted: int
    quarantine_deleted: int
    jobs_deleted: int
    ran_at: datetime
    raw_logs_deleted: int = 0

    def counts_dict(self) -> dict[str, int]:
        return {
            "events": self.events_deleted,
            "alerts": self.alerts_deleted,
            "incidents": self.incidents_deleted,
            "quarantine": self.quarantine_deleted,
            "jobs": self.jobs_deleted,
            "raw_logs": self.raw_logs_deleted,
        }

    @property
    def total_deleted(self) -> int:
        return (
            self.events_deleted
            + self.alerts_deleted
            + self.incidents_deleted
            + self.quarantine_deleted
            + self.jobs_deleted
            + self.raw_logs_deleted
        )


def _to_policy(row: RetentionPolicyRecord) -> RetentionPolicy:
    return RetentionPolicy(
        organization_id=row.organization_id,
        events_days=row.events_days,
        alerts_days=row.alerts_days,
        incidents_days=row.incidents_days,
        quarantine_days=row.quarantine_days,
        jobs_days=row.jobs_days,
        enabled=bool(row.enabled),
        last_run_at=row.last_run_at,
        last_deleted=dict(row.last_deleted) if row.last_deleted is not None else None,
        updated_by=row.updated_by,
        updated_at=row.updated_at,
    )


class RetentionRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, organization_id: str) -> RetentionPolicy:
        row = self._session.scalar(
            select(RetentionPolicyRecord).where(
                RetentionPolicyRecord.organization_id == organization_id
            )
        )
        return _to_policy(row) if row is not None else RetentionPolicy(organization_id)

    def upsert(
        self,
        organization_id: str,
        *,
        events_days: int | None,
        alerts_days: int | None,
        incidents_days: int | None,
        quarantine_days: int | None,
        jobs_days: int | None,
        enabled: bool,
        updated_by: str | None,
        now: datetime | None = None,
    ) -> tuple[RetentionPolicy, RetentionPolicy]:
        moment = now or datetime.now(UTC)
        before = self.get(organization_id)
        row = self._session.scalar(
            select(RetentionPolicyRecord).where(
                RetentionPolicyRecord.organization_id == organization_id
            )
        )
        if row is None:
            row = RetentionPolicyRecord(
                organization_id=organization_id,
                events_days=events_days,
                alerts_days=alerts_days,
                incidents_days=incidents_days,
                quarantine_days=quarantine_days,
                jobs_days=jobs_days,
                enabled=enabled,
                last_run_at=None,
                last_deleted=None,
                updated_by=updated_by,
                updated_at=moment,
            )
            self._session.add(row)
        else:
            row.events_days = events_days
            row.alerts_days = alerts_days
            row.incidents_days = incidents_days
            row.quarantine_days = quarantine_days
            row.jobs_days = jobs_days
            row.enabled = enabled
            row.updated_by = updated_by
            row.updated_at = moment
        self._session.flush()
        return before, _to_policy(row)


def _count(result: object) -> int:
    return int(result.rowcount or 0) if isinstance(result, CursorResult) else 0


def enforce_retention(
    session: Session,
    organization_id: str,
    *,
    now: datetime | None = None,
    force: bool = False,
    raw_log_store: Any = None,
    clickhouse_store: Any = None,
) -> RetentionRunSummary:
    """Purge rows older than ``organization_id``'s retention windows. Never touches audit_log."""
    moment = now or datetime.now(UTC)
    scope_session(session, organization_id)
    row = session.scalar(
        select(RetentionPolicyRecord).where(
            RetentionPolicyRecord.organization_id == organization_id
        )
    )
    if row is None or (not row.enabled and not force):
        return RetentionRunSummary(organization_id, 0, 0, 0, 0, 0, moment)

    events_deleted = 0
    raw_logs_deleted = 0
    if row.events_days is not None:
        cutoff = moment - timedelta(days=row.events_days)
        events_deleted = _count(
            session.execute(
                delete(EventRecord).where(
                    EventRecord.organization_id == organization_id,
                    EventRecord.ts < cutoff,
                )
            )
        )
        if raw_log_store is not None:
            raw_logs_deleted = int(
                raw_log_store.purge_expired(session, organization_id, cutoff=cutoff)
            )
        else:
            raw_logs_deleted = _count(
                session.execute(
                    delete(RawLogObjectRecord).where(
                        RawLogObjectRecord.organization_id == organization_id,
                        RawLogObjectRecord.created_at < cutoff,
                    )
                )
            )
        if clickhouse_store is not None:
            clickhouse_store.delete_expired(organization_id, cutoff=cutoff)

    alerts_deleted = 0
    if row.alerts_days is not None:
        cutoff = moment - timedelta(days=row.alerts_days)
        alerts_deleted = _count(
            session.execute(
                delete(AlertRecord).where(
                    AlertRecord.organization_id == organization_id,
                    AlertRecord.last_seen < cutoff,
                )
            )
        )

    incidents_deleted = 0
    if row.incidents_days is not None:
        cutoff = moment - timedelta(days=row.incidents_days)
        incidents_deleted = _count(
            session.execute(
                delete(IncidentRecord).where(
                    IncidentRecord.organization_id == organization_id,
                    IncidentRecord.status.in_(_CLOSED_INCIDENT_STATUSES),
                    IncidentRecord.updated_at < cutoff,
                )
            )
        )

    quarantine_deleted = 0
    if row.quarantine_days is not None:
        cutoff = moment - timedelta(days=row.quarantine_days)
        quarantine_deleted = _count(
            session.execute(
                delete(QuarantineRecord).where(
                    QuarantineRecord.organization_id == organization_id,
                    QuarantineRecord.quarantined_at < cutoff,
                )
            )
        )

    jobs_deleted = 0
    if row.jobs_days is not None:
        cutoff = moment - timedelta(days=row.jobs_days)
        jobs_deleted = _count(
            session.execute(
                delete(BackgroundJobRecord).where(
                    BackgroundJobRecord.organization_id == organization_id,
                    BackgroundJobRecord.status.in_(_FINISHED_JOB_STATUSES),
                    BackgroundJobRecord.finished_at.is_not(None),
                    BackgroundJobRecord.finished_at < cutoff,
                )
            )
        )

    summary = RetentionRunSummary(
        organization_id=organization_id,
        events_deleted=events_deleted,
        alerts_deleted=alerts_deleted,
        incidents_deleted=incidents_deleted,
        quarantine_deleted=quarantine_deleted,
        jobs_deleted=jobs_deleted,
        ran_at=moment,
        raw_logs_deleted=raw_logs_deleted,
    )
    row.last_run_at = moment
    row.last_deleted = summary.counts_dict()
    session.flush()
    log.info(
        "retention_enforced",
        organization_id=organization_id,
        total_deleted=summary.total_deleted,
        **summary.counts_dict(),
    )
    return summary


def enforce_all_enabled(
    session_factory: Callable[[], Session], *, now: datetime | None = None
) -> list[RetentionRunSummary]:
    """Run retention enforcement for every organization with an enabled policy."""
    moment = now or datetime.now(UTC)
    with session_factory() as session:
        scope_session(session, None)
        org_ids = list(
            session.scalars(
                select(RetentionPolicyRecord.organization_id).where(
                    RetentionPolicyRecord.enabled.is_(True)
                )
            ).all()
        )
    summaries: list[RetentionRunSummary] = []
    for org_id in org_ids:
        with session_factory() as session:
            summary = enforce_retention(session, org_id, now=moment)
            session.commit()
            summaries.append(summary)
    return summaries
