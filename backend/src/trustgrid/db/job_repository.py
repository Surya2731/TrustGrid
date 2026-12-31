"""Persistence for durable background jobs with lease-based claiming (PLT-09).

Workers claim work without double execution:
  * On PostgreSQL: ``SELECT ... FOR UPDATE SKIP LOCKED LIMIT 1`` inside a short claim transaction.
  * On SQLite: an atomic conditional ``UPDATE`` checking status/lease and ``rowcount == 1``.

Jobs whose worker crashed have their lease expire (``lease_until <= now``) and are reclaimed by
another worker up to ``max_attempts``. Exhausted expired jobs are marked ``failed``.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast
from uuid import uuid4

from sqlalchemy import CursorResult, and_, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgrid.db.dialect import is_postgresql
from trustgrid.db.models import BackgroundJobRecord
from trustgrid.db.tenancy import organization_for_insert

JobStatus = Literal["queued", "running", "done", "failed"]


@dataclass(frozen=True)
class BackgroundJob:
    id: str
    organization_id: str
    kind: str
    status: JobStatus
    idempotency_key: str | None
    payload: dict[str, Any]
    result: dict[str, Any] | None
    error: str | None
    worker_id: str | None
    lease_until: datetime | None
    attempts: int
    max_attempts: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    updated_at: datetime


def _job_from(row: BackgroundJobRecord) -> BackgroundJob:
    return BackgroundJob(
        id=row.id,
        organization_id=row.organization_id,
        kind=row.kind,
        status=row.status,  # type: ignore[arg-type]
        idempotency_key=row.idempotency_key,
        payload=dict(row.payload),
        result=dict(row.result) if row.result is not None else None,
        error=row.error,
        worker_id=row.worker_id,
        lease_until=row.lease_until,
        attempts=row.attempts,
        max_attempts=row.max_attempts,
        created_at=row.created_at,
        started_at=row.started_at,
        finished_at=row.finished_at,
        updated_at=row.updated_at,
    )


class JobRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def enqueue(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        organization_id: str | None = None,
        job_id: str | None = None,
        idempotency_key: str | None = None,
        max_attempts: int = 3,
        now: datetime | None = None,
    ) -> tuple[BackgroundJob, bool]:
        """Insert a queued job. Returns ``(job, created)``.

        When ``idempotency_key`` is given and a job with the same ``(organization_id, key)``
        already exists, the existing job is returned untouched with ``created=False``.
        """
        org = organization_id or organization_for_insert(self._session)
        if idempotency_key is not None:
            existing = self._session.scalar(
                select(BackgroundJobRecord).where(
                    BackgroundJobRecord.organization_id == org,
                    BackgroundJobRecord.idempotency_key == idempotency_key,
                )
            )
            if existing is not None:
                return _job_from(existing), False

        moment = now or datetime.now(UTC)
        row = BackgroundJobRecord(
            id=job_id or str(uuid4()),
            organization_id=org,
            kind=kind,
            status="queued",
            idempotency_key=idempotency_key,
            payload=dict(payload),
            result=None,
            error=None,
            worker_id=None,
            lease_until=None,
            attempts=0,
            max_attempts=max(1, max_attempts),
            created_at=moment,
            started_at=None,
            finished_at=None,
            updated_at=moment,
        )
        try:
            with self._session.begin_nested():
                self._session.add(row)
                self._session.flush()
            return _job_from(row), True
        except IntegrityError:
            if idempotency_key is None:
                raise
            existing = self._session.scalar(
                select(BackgroundJobRecord).where(
                    BackgroundJobRecord.organization_id == org,
                    BackgroundJobRecord.idempotency_key == idempotency_key,
                )
            )
            if existing is not None:
                return _job_from(existing), False
            raise

    def get(self, job_id: str) -> BackgroundJob | None:
        row = self._session.scalar(
            select(BackgroundJobRecord).where(BackgroundJobRecord.id == job_id)
        )
        return _job_from(row) if row is not None else None

    def has_queued(self, kind: str, *, organization_id: str | None = None) -> bool:
        org = organization_id or organization_for_insert(self._session)
        found = self._session.scalar(
            select(BackgroundJobRecord.id)
            .where(
                BackgroundJobRecord.organization_id == org,
                BackgroundJobRecord.kind == kind,
                BackgroundJobRecord.status == "queued",
            )
            .limit(1)
        )
        return found is not None

    def list_jobs(
        self,
        *,
        status: str | None = None,
        kind: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> tuple[list[BackgroundJob], int]:
        conditions = []
        if status is not None:
            conditions.append(BackgroundJobRecord.status == status)
        if kind is not None:
            conditions.append(BackgroundJobRecord.kind == kind)
        total = (
            self._session.scalar(
                select(func.count()).select_from(BackgroundJobRecord).where(*conditions)
            )
            or 0
        )
        offset = (page - 1) * page_size
        rows = self._session.scalars(
            select(BackgroundJobRecord)
            .where(*conditions)
            .order_by(BackgroundJobRecord.created_at.desc(), BackgroundJobRecord.id.desc())
            .limit(page_size)
            .offset(offset)
        ).all()
        return [_job_from(row) for row in rows], total

    def expire_exhausted(self, now: datetime) -> int:
        """Mark expired running jobs that have no attempts left as failed."""
        result = cast(
            CursorResult[Any],
            self._session.execute(
                update(BackgroundJobRecord)
                .where(
                    BackgroundJobRecord.status == "running",
                    BackgroundJobRecord.lease_until <= now,
                    BackgroundJobRecord.attempts >= BackgroundJobRecord.max_attempts,
                )
                .values(
                    status="failed",
                    error="Worker lease expired after maximum attempts",
                    lease_until=None,
                    finished_at=now,
                    updated_at=now,
                )
            ),
        )
        return int(result.rowcount or 0)

    def claim_next(
        self,
        worker_id: str,
        now: datetime,
        *,
        lease_seconds: int = 60,
        kinds: Sequence[str] | None = None,
    ) -> BackgroundJob | None:
        """Atomically claim the next eligible job and commit the claim.

        Caller should use an unscoped session (``scope_session(session, None)``) so the worker can
        serve all organizations.
        """
        self.expire_exhausted(now)
        eligible = or_(
            BackgroundJobRecord.status == "queued",
            and_(
                BackgroundJobRecord.status == "running",
                BackgroundJobRecord.lease_until <= now,
                BackgroundJobRecord.attempts < BackgroundJobRecord.max_attempts,
            ),
        )
        conditions = [eligible]
        if kinds is not None:
            conditions.append(BackgroundJobRecord.kind.in_(list(kinds)))
        lease_until = now + timedelta(seconds=lease_seconds)

        if is_postgresql(self._session):
            row = self._session.scalar(
                select(BackgroundJobRecord)
                .where(*conditions)
                .order_by(BackgroundJobRecord.created_at.asc(), BackgroundJobRecord.id.asc())
                .limit(1)
                .with_for_update(skip_locked=True)
            )
            if row is None:
                self._session.commit()
                return None
            row.status = "running"
            row.worker_id = worker_id
            row.lease_until = lease_until
            row.attempts += 1
            if row.started_at is None:
                row.started_at = now
            row.updated_at = now
            claimed = _job_from(row)
            self._session.commit()
            return claimed

        # SQLite path: conditional UPDATE guarantees only one worker wins a candidate row.
        candidate_ids = list(
            self._session.scalars(
                select(BackgroundJobRecord.id)
                .where(*conditions)
                .order_by(BackgroundJobRecord.created_at.asc(), BackgroundJobRecord.id.asc())
                .limit(10)
            )
        )
        for candidate_id in candidate_ids:
            updated = cast(
                CursorResult[Any],
                self._session.execute(
                    update(BackgroundJobRecord)
                    .where(BackgroundJobRecord.id == candidate_id, *conditions)
                    .values(
                        status="running",
                        worker_id=worker_id,
                        lease_until=lease_until,
                        attempts=BackgroundJobRecord.attempts + 1,
                        started_at=func.coalesce(BackgroundJobRecord.started_at, now),
                        updated_at=now,
                    )
                ),
            )
            if updated.rowcount == 1:
                row = self._session.get(BackgroundJobRecord, candidate_id)
                claimed_job = _job_from(row) if row is not None else None
                self._session.commit()
                return claimed_job
        self._session.commit()
        return None

    def renew_lease(
        self,
        job_id: str,
        worker_id: str,
        now: datetime,
        *,
        lease_seconds: int = 60,
    ) -> bool:
        """Extend the lease for a job this worker still owns. Returns False if lost."""
        result = cast(
            CursorResult[Any],
            self._session.execute(
                update(BackgroundJobRecord)
                .where(
                    BackgroundJobRecord.id == job_id,
                    BackgroundJobRecord.status == "running",
                    BackgroundJobRecord.worker_id == worker_id,
                )
                .values(
                    lease_until=now + timedelta(seconds=lease_seconds),
                    updated_at=now,
                )
            ),
        )
        self._session.commit()
        return (result.rowcount or 0) == 1

    def mark_done(
        self,
        job_id: str,
        worker_id: str,
        result: dict[str, Any],
        now: datetime,
    ) -> bool:
        updated = cast(
            CursorResult[Any],
            self._session.execute(
                update(BackgroundJobRecord)
                .where(
                    BackgroundJobRecord.id == job_id,
                    BackgroundJobRecord.status == "running",
                    BackgroundJobRecord.worker_id == worker_id,
                )
                .values(
                    status="done",
                    result=dict(result),
                    error=None,
                    lease_until=None,
                    finished_at=now,
                    updated_at=now,
                )
            ),
        )
        self._session.commit()
        return (updated.rowcount or 0) == 1

    def mark_failed(
        self,
        job_id: str,
        worker_id: str,
        error: str,
        now: datetime,
        *,
        retry: bool = True,
    ) -> bool:
        row = self._session.scalar(
            select(BackgroundJobRecord).where(
                BackgroundJobRecord.id == job_id,
                BackgroundJobRecord.status == "running",
                BackgroundJobRecord.worker_id == worker_id,
            )
        )
        if row is None:
            self._session.commit()
            return False
        short_error = error.strip()[:500] or "Job failed"
        if retry and row.attempts < row.max_attempts:
            row.status = "queued"
            row.worker_id = None
            row.lease_until = None
            row.error = short_error
            row.updated_at = now
        else:
            row.status = "failed"
            row.lease_until = None
            row.error = short_error
            row.finished_at = now
            row.updated_at = now
        self._session.commit()
        return True
