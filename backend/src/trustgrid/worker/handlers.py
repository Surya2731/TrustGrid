"""Idempotent job handlers for out-of-process background workers (PLT-09).

Every handler must be safe to run again if a previous worker crashed partway through:
  * ``event_ingest`` inserts events in bounded chunks using ``EventRepository.insert_new``,
    which deduplicates by deterministic content-derived event IDs, and renews the lease between
    chunks. The staged input file stays on disk until the job is marked done.
  * ``collector_run`` delegates to ``CollectorEngine.run`` which checkpoints per batch.
  * ``detect`` delegates to ``detect_and_store`` which merges alerts idempotently.
"""

import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.api.locks import write_lock
from trustgrid.audit.export import AUDIT_EXPORT_JOB_KIND, deliver_audit_export
from trustgrid.collect.engine import CollectorEngine
from trustgrid.core.config import Settings
from trustgrid.db.backup_service import BACKUP_JOB_KIND, run_managed_backup
from trustgrid.db.job_repository import BackgroundJob
from trustgrid.db.repositories import EventRepository
from trustgrid.db.retention import RETENTION_JOB_KIND, enforce_retention
from trustgrid.db.tenancy import scope_session
from trustgrid.detect.store import RuleStore
from trustgrid.identity.snapshot_service import RECOMPUTE_JOB_KIND, recompute_organization_risk
from trustgrid.incidents.detection import detect_and_store, rules_in_force
from trustgrid.ingest.event_service import EventIngestService, Prepared
from trustgrid.ingest.normalize import zone_named
from trustgrid.schemas.collector import Trigger

DEFAULT_EVENT_BATCH_SIZE = 2000


class LeaseLostError(RuntimeError):
    """Raised when a worker discovers another worker took over its expired job lease."""


@dataclass(frozen=True)
class JobContext:
    session_factory: Callable[[], Session]
    settings: Settings
    worker_id: str
    job: BackgroundJob
    renew_lease: Callable[[], bool]
    batch_size: int = DEFAULT_EVENT_BATCH_SIZE


Handler = Callable[[JobContext], dict[str, Any]]


def jobs_dir(settings: Settings) -> Path:
    return (settings.data_dir / "jobs").resolve()


def stage_job_file(settings: Settings, job_id: str, data: bytes, *, suffix: str = ".log") -> Path:
    """Atomically write staged job input inside ``data_dir/jobs`` with mode 0600."""
    folder = jobs_dir(settings)
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    target = (folder / f"{job_id}{suffix}").resolve()
    if not target.is_relative_to(folder):
        raise ValueError("Invalid job file path")
    tmp = folder / f".{job_id}{suffix}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return target


def resolve_staged_file(settings: Settings, raw_path: str) -> Path:
    """Verify a staged file path stays inside ``data_dir/jobs`` (no path traversal)."""
    folder = jobs_dir(settings)
    candidate = Path(raw_path).resolve()
    if not candidate.is_relative_to(folder):
        raise ValueError("Job file path must be inside the jobs staging directory")
    return candidate


def cleanup_staged_file(settings: Settings, payload: dict[str, Any]) -> None:
    raw = payload.get("file_path")
    if not isinstance(raw, str) or not payload.get("cleanup_file", True):
        return
    try:
        path = resolve_staged_file(settings, raw)
    except ValueError:
        return
    path.unlink(missing_ok=True)


def handle_event_ingest(ctx: JobContext) -> dict[str, Any]:
    """Ingest a staged log file in crash-safe, idempotent batches."""
    payload = ctx.job.payload
    file_path = resolve_staged_file(ctx.settings, str(payload["file_path"]))
    parser = str(payload["parser"])
    source_id = str(payload["source_id"])
    tz_name = str(payload.get("time_zone", "UTC"))
    zone = zone_named(tz_name) or UTC
    synthetic = bool(payload.get("synthetic", False))
    batch_size = max(1, int(payload.get("batch_size") or ctx.batch_size))

    data = file_path.read_bytes()

    # Prepare (parse + normalize) outside any DB write transaction.
    with ctx.session_factory() as prep_session:
        scope_session(prep_session, ctx.job.organization_id)
        prepared = EventIngestService(prep_session, ctx.settings).prepare(
            parser=parser,
            source_id=source_id,
            data=data,
            zone=zone,
            synthetic=synthetic,
        )

    accepted = 0
    duplicates = 0
    events = prepared.events
    for start in range(0, len(events), batch_size):
        chunk = events[start : start + batch_size]
        with ctx.session_factory() as session:
            scope_session(session, ctx.job.organization_id)
            with write_lock(session):
                added, dupes = EventRepository(session).insert_new(chunk, chunk=batch_size)
                session.commit()
        accepted += added
        duplicates += dupes
        if not ctx.renew_lease():
            raise LeaseLostError(f"Lost lease on job {ctx.job.id} during event_ingest")

    quarantine_stored = 0
    if prepared.problems:
        with ctx.session_factory() as session:
            scope_session(session, ctx.job.organization_id)
            service = EventIngestService(session, ctx.settings)
            empty_events = Prepared(
                parsed=prepared.parsed,
                source_id=prepared.source_id,
                moment=prepared.moment,
                synthetic=prepared.synthetic,
                events=[],
                problems=prepared.problems,
            )
            with write_lock(session):
                # again=True prevents duplicate quarantine entries on retry
                report = service.store(empty_events, again=True)
                session.commit()
            quarantine_stored = report.quarantine_stored

    return {
        "parser": parser,
        "source_id": source_id,
        "received": prepared.parsed.total,
        "accepted": accepted,
        "duplicates": duplicates,
        "quarantined": len(prepared.problems),
        "quarantine_stored": quarantine_stored,
        "truncated": prepared.parsed.truncated,
    }


def handle_collector_run(ctx: JobContext) -> dict[str, Any]:
    """Run one collector out-of-process."""
    collector_id = str(ctx.job.payload["collector_id"])
    engine = CollectorEngine(ctx.settings, ctx.session_factory)
    run = engine.run(collector_id, Trigger.MANUAL)
    return {
        "collector_id": collector_id,
        "run_id": run.id,
        "status": run.status.value,
        "received": run.received,
        "accepted": run.accepted,
        "duplicates": run.duplicates,
        "quarantined": run.quarantined,
    }


def handle_detect(ctx: JobContext) -> dict[str, Any]:
    """Run detection rules for the job's organization."""
    days = max(1, min(90, int(ctx.job.payload.get("days", 7))))
    now = datetime.now(UTC)
    since = now - timedelta(days=days)
    rule_store = RuleStore(
        Path(__file__).resolve().parent.parent / "detect" / "builtin",
        ctx.settings.rules_dir or ctx.settings.data_dir / "rules",
    )
    with ctx.session_factory() as session:
        scope_session(session, ctx.job.organization_id)
        rules = rules_in_force(session, rule_store)
    counts = detect_and_store(
        ctx.session_factory,
        ctx.settings,
        ctx.job.organization_id,
        now,
        rules,
        since,
    )
    return {
        "days": days,
        "scanned_events": counts.scanned,
        "truncated": counts.truncated,
        "new_alerts": counts.new_alerts,
        "updated_alerts": counts.updated_alerts,
        "new_incidents": counts.new_incidents,
        "updated_incidents": counts.updated_incidents,
    }


def handle_recompute_findings(ctx: JobContext) -> dict[str, Any]:
    """Recompute and store identity findings and risk scores for one organization (PLT-10)."""
    with ctx.session_factory() as session:
        scope_session(session, ctx.job.organization_id)
        with write_lock(session):
            summary = recompute_organization_risk(session, ctx.settings, ctx.job.organization_id)
            session.commit()
    return {
        "organization_id": summary.organization_id,
        "identities": summary.identities,
        "score": summary.score,
        "at_risk": summary.at_risk,
        "computed_at": summary.computed_at.isoformat(),
    }


def handle_backup_run(ctx: JobContext) -> dict[str, Any]:
    """Create an encrypted managed backup and run automated restore verification (PLT-08)."""
    payload = ctx.job.payload
    encrypt = payload.get("encrypt")
    do_test = payload.get("test_restore")
    summary = run_managed_backup(
        ctx.session_factory,
        ctx.settings,
        actor_email=payload.get("actor_email"),
        encrypt=bool(encrypt) if encrypt is not None else None,
        run_restore_test=bool(do_test) if do_test is not None else None,
    )
    return {
        "backup_id": summary.id,
        "archive_name": summary.archive_name,
        "encrypted": summary.encrypted,
        "key_version": summary.key_version,
        "total_rows": summary.total_rows,
        "restore_tested": summary.restore_tested,
        "restore_status": summary.restore_status,
    }


def handle_audit_export(ctx: JobContext) -> dict[str, Any]:
    """Deliver pending audit entries for a SIEM export target out-of-process (FND-25)."""
    target_id = str(ctx.job.payload["target_id"])
    limit = max(1, min(5000, int(ctx.job.payload.get("limit", 500))))
    with ctx.session_factory() as session:
        scope_session(session, ctx.job.organization_id)
        result = deliver_audit_export(session, ctx.settings, target_id, limit=limit)
        session.commit()
    return {
        "target_id": result.target_id,
        "status": result.status,
        "exported": result.exported,
        "last_seq": result.last_seq,
        "error": result.error,
    }


def handle_retention_enforce(ctx: JobContext) -> dict[str, Any]:
    """Enforce data retention policy for one organization out-of-process (FND-26)."""
    force = bool(ctx.job.payload.get("force", False))
    with ctx.session_factory() as session:
        summary = enforce_retention(session, ctx.job.organization_id, force=force)
        session.commit()
    return {
        "organization_id": summary.organization_id,
        "total_deleted": summary.total_deleted,
        **summary.counts_dict(),
    }


class HandlerRegistry:
    def __init__(self, handlers: dict[str, Handler] | None = None) -> None:
        self._handlers: dict[str, Handler] = dict(handlers or {})

    def register(self, kind: str, handler: Handler) -> None:
        self._handlers[kind] = handler

    def get(self, kind: str) -> Handler | None:
        return self._handlers.get(kind)


def default_registry() -> HandlerRegistry:
    registry = HandlerRegistry()
    registry.register("event_ingest", handle_event_ingest)
    registry.register("collector_run", handle_collector_run)
    registry.register("detect", handle_detect)
    registry.register(RECOMPUTE_JOB_KIND, handle_recompute_findings)
    registry.register(BACKUP_JOB_KIND, handle_backup_run)
    registry.register(AUDIT_EXPORT_JOB_KIND, handle_audit_export)
    registry.register(RETENTION_JOB_KIND, handle_retention_enforce)
    return registry
