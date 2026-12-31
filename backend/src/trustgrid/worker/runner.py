"""Worker execution loop: claim, run, renew lease, retry on failure (PLT-09)."""

import os
import socket
import threading
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from trustgrid.collect.engine import CollectorEngine
from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.db.backup_service import is_backup_due, run_managed_backup
from trustgrid.db.job_repository import BackgroundJob, JobRepository
from trustgrid.db.tenancy import scope_session
from trustgrid.worker.handlers import (
    DEFAULT_EVENT_BATCH_SIZE,
    HandlerRegistry,
    JobContext,
    LeaseLostError,
    cleanup_staged_file,
    default_registry,
)

log = get_logger("trustgrid.worker")


def make_worker_id() -> str:
    host = socket.gethostname()[:24]
    return f"{host}-{os.getpid()}-{uuid4().hex[:8]}"


class Worker:
    """Claims durable jobs from ``background_jobs`` and runs them out-of-process."""

    def __init__(
        self,
        session_factory: Callable[[], Session],
        settings: Settings,
        *,
        worker_id: str | None = None,
        lease_seconds: int | None = None,
        poll_seconds: float | None = None,
        registry: HandlerRegistry | None = None,
        kinds: Sequence[str] | None = None,
        batch_size: int = DEFAULT_EVENT_BATCH_SIZE,
        run_scheduled: bool = False,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.session_factory = session_factory
        self.settings = settings
        self.worker_id = worker_id or make_worker_id()
        self.lease_seconds = lease_seconds or settings.worker_lease_seconds
        self.poll_seconds = poll_seconds or settings.worker_poll_seconds
        self.registry = registry or default_registry()
        self.kinds = tuple(kinds) if kinds is not None else None
        self.batch_size = batch_size
        self.run_scheduled = run_scheduled
        self.clock = clock
        self._collectors = CollectorEngine(settings, session_factory) if run_scheduled else None
        self._last_schedule_at: float = 0.0

    def _claim(self, now: datetime) -> BackgroundJob | None:
        for attempt in range(5):
            try:
                with self.session_factory() as session:
                    scope_session(session, None)
                    return JobRepository(session).claim_next(
                        self.worker_id,
                        now,
                        lease_seconds=self.lease_seconds,
                        kinds=self.kinds,
                    )
            except OperationalError:
                if attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
        return None

    def _renew(self, job_id: str) -> bool:
        with self.session_factory() as session:
            scope_session(session, None)
            return JobRepository(session).renew_lease(
                job_id,
                self.worker_id,
                self.clock(),
                lease_seconds=self.lease_seconds,
            )

    def run_once(self, now: datetime | None = None) -> BackgroundJob | None:
        """Claim and execute at most one eligible job. Returns the updated job or None."""
        moment = now or self.clock()
        job = self._claim(moment)
        if job is None:
            return None

        handler = self.registry.get(job.kind)
        if handler is None:
            with self.session_factory() as session:
                scope_session(session, None)
                JobRepository(session).mark_failed(
                    job.id,
                    self.worker_id,
                    f"Unknown job kind: {job.kind}",
                    self.clock(),
                    retry=False,
                )
                return JobRepository(session).get(job.id)

        ctx = JobContext(
            session_factory=self.session_factory,
            settings=self.settings,
            worker_id=self.worker_id,
            job=job,
            renew_lease=lambda: self._renew(job.id),
            batch_size=self.batch_size,
        )

        log.info(
            "job_started",
            job_id=job.id,
            kind=job.kind,
            organization_id=job.organization_id,
            attempt=job.attempts,
            worker_id=self.worker_id,
        )
        try:
            result = handler(ctx)
        except LeaseLostError as error:
            log.warning("job_lease_lost", job_id=job.id, worker_id=self.worker_id, error=str(error))
            with self.session_factory() as session:
                scope_session(session, None)
                return JobRepository(session).get(job.id)
        except Exception as error:  # noqa: BLE001 - worker must catch any handler failure
            log.error(
                "job_failed",
                job_id=job.id,
                kind=job.kind,
                attempt=job.attempts,
                worker_id=self.worker_id,
                error=type(error).__name__,
            )
            with self.session_factory() as session:
                scope_session(session, None)
                repo = JobRepository(session)
                repo.mark_failed(
                    job.id,
                    self.worker_id,
                    f"{type(error).__name__}: {error}",
                    self.clock(),
                    retry=True,
                )
                updated = repo.get(job.id)
            if updated is not None and updated.status == "failed":
                cleanup_staged_file(self.settings, job.payload)
            return updated

        with self.session_factory() as session:
            scope_session(session, None)
            repo = JobRepository(session)
            marked = repo.mark_done(job.id, self.worker_id, result, self.clock())
            updated = repo.get(job.id)
        if marked:
            cleanup_staged_file(self.settings, job.payload)
            log.info(
                "job_finished",
                job_id=job.id,
                kind=job.kind,
                worker_id=self.worker_id,
            )
        return updated

    def _maybe_run_scheduled(self) -> None:
        if self._collectors is None:
            return
        now_mono = time.monotonic()
        if now_mono - self._last_schedule_at < self.settings.collect_poll_seconds:
            return
        self._last_schedule_at = now_mono
        try:
            self._collectors.run_due()
            self._collectors.detect_new()
            with self.session_factory() as session:
                due = is_backup_due(session, self.settings, self.clock())
            if due:
                run_managed_backup(self.session_factory, self.settings)
        except Exception as error:  # noqa: BLE001 - scheduled sweep must never crash the worker
            log.error("worker_schedule_failed", kind=type(error).__name__)

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        """Poll for jobs until ``stop_event`` is set."""
        stopper = stop_event or threading.Event()
        log.info(
            "worker_started",
            worker_id=self.worker_id,
            poll_seconds=self.poll_seconds,
            lease_seconds=self.lease_seconds,
        )
        while not stopper.is_set():
            ran = self.run_once()
            self._maybe_run_scheduled()
            if ran is None:
                stopper.wait(self.poll_seconds)
        log.info("worker_stopped", worker_id=self.worker_id)
