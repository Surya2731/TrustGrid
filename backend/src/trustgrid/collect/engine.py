"""The collection engine (TEL-17): runs collectors, keeps their place, and survives failures.

One run: claim the collector, read its data in batches, save each batch together with the new
checkpoint in one transaction, then write down how it went. So:
  * a crash loses nothing: the unsaved batch is read again, and saved events are recognised;
  * one collector's failure never touches another (each run has its own session and its own error
    handling), and a file that cannot be read does not stop the files after it;
  * a failing collector is tried again later and later, up to every 6 hours, and at once when a
    person asks.
"""

import shutil
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy.orm import Session

from trustgrid.api.locks import bulk_write_lock
from trustgrid.auth.secret_box import box_for_session
from trustgrid.collect.errors import CollectError
from trustgrid.collect.http import Fetch, fetch
from trustgrid.collect.pack import Pack, packs
from trustgrid.collect.readers import ApiReader, Batch, Folder, FolderReader, Reader
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, ExternalCallsDisabledError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.core.network import require_external_calls
from trustgrid.db.collector_repository import CollectorRepository
from trustgrid.db.tenancy import scope_session
from trustgrid.incidents.auto import AutoDetector
from trustgrid.ingest.event_service import EventIngestService, Prepared
from trustgrid.ingest.normalize import zone_named
from trustgrid.schemas.collector import Collector, CollectorRun, RunStatus, Transport, Trigger

log = get_logger("trustgrid.collect")
LEASE = timedelta(minutes=30)  # longer than any batch takes; renewed with each one
MAX_BACKOFF = timedelta(hours=6)


@dataclass
class _Tally:
    """What a run has done so far."""

    batches: int = 0
    failed_batches: int = 0
    received: int = 0
    accepted: int = 0
    duplicates: int = 0
    quarantined: int = 0
    newest: datetime | None = None
    problem: CollectError | None = None  # the first batch that could not be read


def next_run(
    collector: Collector, failures: int, now: datetime, *, more: bool, retry_after: int | None
) -> datetime:
    """When to run again: at once if data is waiting, later and later while it fails."""
    interval = timedelta(minutes=collector.interval_minutes)
    if failures == 0:
        return now if more else now + interval
    backoff: timedelta = min(interval * 2 ** min(failures, 10), max(MAX_BACKOFF, interval))
    return now + max(backoff, timedelta(seconds=retry_after or 0))


def read_batch(
    service: EventIngestService, collector: Collector, pack: Pack, batch: Batch, now: datetime
) -> Prepared | None:
    """The events of a batch; None for one that could not be fetched. No database is touched, so
    nobody has to wait for it."""
    if batch.error is not None:
        return None
    return service.prepare(
        parser=pack.parser,
        source_id=collector.source_id,
        data=batch.data,
        zone=zone_named(collector.time_zone) or UTC,
        synthetic=collector.synthetic,
        now=now,
    )


def save_batch(
    session: Session,
    service: EventIngestService,
    collector: Collector,
    batch: Batch,
    prepared: Prepared | None,
    tally: _Tally,
) -> None:
    """Store the events of one batch and move the checkpoint. The caller commits."""
    tally.batches += 1
    if prepared is None:
        tally.failed_batches += 1
        tally.problem = tally.problem or batch.error
        return
    report = service.store(prepared, again=collector.transport is Transport.API)
    tally.received += report.received
    tally.accepted += report.accepted
    tally.duplicates += report.duplicates
    tally.quarantined += report.quarantined
    if report.accepted and report.newest_event_at is not None:
        tally.newest = max(tally.newest or report.newest_event_at, report.newest_event_at)
    if batch.checkpoint is not None:
        CollectorRepository(session).change(collector.id, {"checkpoint": batch.checkpoint})


def _status(tally: _Tally, error: CollectError | None) -> RunStatus:
    if error is not None:
        return RunStatus.BLOCKED if error.code == "outbound_off" else RunStatus.FAILED
    if tally.failed_batches and tally.failed_batches == tally.batches:
        return RunStatus.FAILED
    if tally.failed_batches or (tally.quarantined and tally.quarantined == tally.received):
        return RunStatus.PARTIAL
    return RunStatus.OK if tally.received else RunStatus.EMPTY


def finish(
    session: Session,
    collector: Collector,
    run: CollectorRun,
    tally: _Tally,
    error: CollectError | None,
    now: datetime,
    *,
    more: bool = False,
) -> CollectorRun:
    """Write down how a run went and when the next one is. The caller commits."""
    status = _status(tally, error)
    problem = error or tally.problem
    failures = collector.failures + 1 if status in (RunStatus.FAILED, RunStatus.BLOCKED) else 0
    done = run.model_copy(
        update={
            "status": status,
            "finished_at": now,
            "batches": tally.batches,
            "failed_batches": tally.failed_batches,
            "received": tally.received,
            "accepted": tally.accepted,
            "duplicates": tally.duplicates,
            "quarantined": tally.quarantined,
            "error_code": problem.code if problem else None,
            "error": problem.message[:255] if problem else None,
        }
    )
    values: dict[str, object] = {
        "lease_until": None,
        "last_run_at": now,
        "last_status": status.value,
        "last_error": done.error,
        "failures": failures,
        "next_run_at": next_run(
            collector, failures, now, more=more, retry_after=error.retry_after if error else None
        ),
    }
    if failures == 0:
        values["last_success_at"] = now
    if tally.newest is not None:
        values["last_event_at"] = max(collector.last_event_at or tally.newest, tally.newest)
        values["lag_minutes"] = max(0, int((now - tally.newest).total_seconds() // 60))
    repository = CollectorRepository(session)
    repository.finish_run(done)
    repository.change(collector.id, values)
    repository.drop_old_runs(collector.id)
    return done


def collect_now(
    session: Session, collector: Collector, batches: Iterable[Batch], now: datetime
) -> CollectorRun:
    """A whole run inside the caller's session, for the demo loader. The caller commits."""
    run = CollectorRun(
        collector_id=collector.id,
        trigger=Trigger.SCHEDULE,
        status=RunStatus.RUNNING,
        started_at=now,
    )
    CollectorRepository(session).add_run(run, collector.organization_id)
    tally = _Tally()
    for batch in batches:
        service = EventIngestService(session)
        prepared = read_batch(service, collector, packs()[collector.pack_id], batch, now)
        save_batch(session, service, collector, batch, prepared, tally)
    return finish(session, collector, run, tally, None, now)


class CollectorEngine:
    def __init__(
        self,
        settings: Settings,
        sessions: Callable[[], Session],
        *,
        fetch: Fetch = fetch,
        sleep: Callable[[float], None] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._settings = settings
        self._sessions = sessions
        self.fetch = fetch
        self._sleep = sleep
        self.clock = clock
        self._detector = AutoDetector(settings, sessions)

    def folder_of(self, collector_id: str) -> Folder:
        root: Path = self._settings.collect_dir or self._settings.data_dir / "collect"
        return Folder(root / collector_id)

    def forget_files(self, collector_id: str) -> None:
        """Delete a removed collector's raw files."""
        shutil.rmtree(self.folder_of(collector_id).root, ignore_errors=True)

    def run_due(self) -> int:
        """Run every collector whose turn it is. Returns how many ran."""
        with self._sessions() as session:
            due = CollectorRepository(session).due(self.clock())
        ran = 0
        for collector_id in due:
            try:
                self.run(collector_id, Trigger.SCHEDULE)
                ran += 1
            except (ConflictError, NotFoundError):
                continue  # another process has it, or it was deleted a moment ago
            except Exception as error:  # noqa: BLE001 - one collector must never stop the others
                log.error("collector_crashed", collector_id=collector_id, kind=type(error).__name__)
        return ran

    def detect_new(self) -> int:
        """Look for alerts in the events that are new, unless `detect_auto` is off. Returns how
        many organizations had some."""
        return self._detector.run(self.clock()) if self._settings.detect_auto else 0

    def run(self, collector_id: str, trigger: Trigger) -> CollectorRun:
        started = self.clock()
        with self._sessions() as session:
            repository = CollectorRepository(session)
            collector = repository.get(collector_id)
            if collector is None:
                raise NotFoundError("Collector not found")
            if not repository.claim(collector_id, started, started + LEASE):
                raise ConflictError("This collector is running already")
            repository.close_interrupted(collector_id, started)
            sealed = repository.credential_of(collector_id)
            run = CollectorRun(
                collector_id=collector_id,
                trigger=trigger,
                status=RunStatus.RUNNING,
                started_at=started,
            )
            repository.add_run(run, collector.organization_id)
            session.commit()

        tally = _Tally()
        error: CollectError | None = None
        more = False
        try:
            pack = packs().get(collector.pack_id)
            if pack is None:
                raise CollectError("no_pack", "The pack of this collector no longer exists")
            reader = self._reader(collector, pack, sealed, started)
            for batch in reader.batches():
                with self._sessions() as session:
                    scope_session(session, collector.organization_id)
                    service = EventIngestService(session, self._settings)
                    prepared = read_batch(service, collector, pack, batch, self.clock())
                    with bulk_write_lock:
                        save_batch(session, service, collector, batch, prepared, tally)
                        CollectorRepository(session).change(
                            collector.id, {"lease_until": self.clock() + LEASE}
                        )
                        session.commit()
                reader.done(batch)
            more = reader.more
        except CollectError as problem:
            error = problem
        except Exception as problem:  # noqa: BLE001 - the run must be closed whatever happened
            # The kind only: an exception's text can hold what it was working on.
            log.error("collector_failed", collector_id=collector_id, kind=type(problem).__name__)
            error = CollectError("internal", "Something went wrong here: see the server log")
        with bulk_write_lock, self._sessions() as session:
            scope_session(session, collector.organization_id)
            done = finish(session, collector, run, tally, error, self.clock(), more=more)
            session.commit()
        log.info(
            "collector_ran",
            collector_id=collector_id,
            pack=collector.pack_id,
            trigger=trigger.value,
            status=done.status.value,
            accepted=done.accepted,
            quarantined=done.quarantined,
            error_code=done.error_code,
        )
        return done

    def _reader(
        self, collector: Collector, pack: Pack, sealed: str | None, now: datetime
    ) -> Reader:
        if collector.transport is Transport.FOLDER:
            folder = self.folder_of(collector.id)
            folder.forget_older_than(now - timedelta(days=self._settings.collect_keep_days))
            return FolderReader(folder, pack, self._settings.collect_max_file_bytes, now)
        try:
            require_external_calls(self._settings, f"collector {pack.id}")
        except ExternalCallsDisabledError:
            raise CollectError(
                "outbound_off",
                "Outbound calls are switched off for this installation "
                "(TRUSTGRID_ALLOW_EXTERNAL_CALLS)",
            ) from None
        if pack.api is None:
            raise CollectError("no_api", "This pack no longer reads from an API")
        if sealed:
            with self._sessions() as session:
                credential = box_for_session(session, self._settings).open(sealed)
        else:
            credential = None
        if credential is None:
            raise CollectError("no_credential", "The credential cannot be read: enter it again")
        extra = {} if self._sleep is None else {"sleep": self._sleep}
        return ApiReader(
            pack.api,
            collector.settings,
            credential,
            collector.checkpoint,
            now,
            self.fetch,
            **extra,
        )


class Repeat:
    """Does some work again and again on a thread of its own: at start, and then every few seconds.
    A failure is logged and does not stop what comes after it."""

    def __init__(
        self, name: str, poll_seconds: float, work: list[tuple[str, Callable[[], int]]]
    ) -> None:
        self._work = work
        self._poll = poll_seconds
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name=name, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def _loop(self) -> None:
        self._first()
        while not self._stop.wait(self._poll):
            self._round()

    def _first(self) -> None:
        self._round()

    def _round(self) -> None:
        for failed, work in self._work:
            if self._stop.is_set():
                return
            self._do(failed, work)

    @staticmethod
    def _do(failed: str, work: Callable[[], int]) -> None:
        try:
            work()
        except Exception as error:  # noqa: BLE001 - e.g. the database is busy: try next time
            log.error(failed, kind=type(error).__name__)


class Scheduler(Repeat):
    """The collectors that are due, then detection on what came in."""

    def __init__(self, engine: CollectorEngine, poll_seconds: float) -> None:
        self._detect = ("detection_schedule_failed", engine.detect_new)
        work = [("collector_schedule_failed", engine.run_due), self._detect]
        super().__init__("collectors", poll_seconds, work)

    def _first(self) -> None:
        # Before anything is collected: from here on detection knows which events are new, so logs
        # that arrive days late are looked at however old they are.
        self._do(*self._detect)
