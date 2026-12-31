"""Managed encrypted backups, retention pruning, and automated restore tests (PLT-08)."""

import hashlib
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.crypto.manager import KeyManager
from trustgrid.db.backup import BackupError, create_backup, verify_restore
from trustgrid.db.models import BackupRunRecord
from trustgrid.db.session import normalize_db_url
from trustgrid.db.tenancy import scope_session

log = get_logger("trustgrid.db.backup_service")
BACKUP_JOB_KIND = "backup_run"
_HASH_CHUNK = 64 * 1024


@dataclass(frozen=True)
class BackupRunSummary:
    id: str
    archive_name: str
    archive_path: str
    encrypted: bool
    key_version: int | None
    size_bytes: int
    sha256: str
    dialect: str
    alembic_revision: str | None
    total_rows: int
    status: str
    error: str | None
    restore_tested: bool
    restore_tested_at: datetime | None
    restore_status: str | None
    restore_error: str | None
    created_by: str | None
    created_at: datetime


def _summary(row: BackupRunRecord) -> BackupRunSummary:
    return BackupRunSummary(
        id=row.id,
        archive_name=Path(row.archive_path).name,
        archive_path=row.archive_path,
        encrypted=row.encrypted,
        key_version=row.key_version,
        size_bytes=row.size_bytes,
        sha256=row.sha256,
        dialect=row.dialect,
        alembic_revision=row.alembic_revision,
        total_rows=row.total_rows,
        status=row.status,
        error=row.error,
        restore_tested=row.restore_tested,
        restore_tested_at=row.restore_tested_at,
        restore_status=row.restore_status,
        restore_error=row.restore_error,
        created_by=row.created_by,
        created_at=row.created_at,
    )


def backup_folder(settings: Settings) -> Path:
    """Return the managed backup directory, creating it with mode 0700 if absent."""
    folder = (settings.backup_dir or (settings.data_dir / "backups")).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o700)
    return folder


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_HASH_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def prune_old_backups(settings: Settings, *, keep_path: Path | None = None) -> int:
    """Delete oldest managed backup files beyond ``settings.backup_keep_count``."""
    folder = backup_folder(settings)
    archives = sorted(
        (
            p
            for p in folder.iterdir()
            if p.is_file() and (p.name.endswith(".tgbackup") or p.name.endswith(".tgbackup.enc"))
        ),
        key=lambda p: (p.stat().st_mtime, p.name),
        reverse=True,
    )
    removed = 0
    keep = max(1, settings.backup_keep_count)
    for old in archives[keep:]:
        if keep_path is not None and old.resolve() == keep_path.resolve():
            continue
        old.unlink(missing_ok=True)
        removed += 1
    if removed:
        log.info("backups_pruned", removed=removed, keep_count=keep)
    return removed


def list_backup_runs(session: Session, *, limit: int = 50) -> list[BackupRunSummary]:
    scope_session(session, None)
    rows = session.scalars(
        select(BackupRunRecord).order_by(desc(BackupRunRecord.created_at)).limit(limit)
    ).all()
    return [_summary(r) for r in rows]


def is_backup_due(session: Session, settings: Settings, now: datetime) -> bool:
    """Return True if scheduled backups are enabled and the last OK backup is overdue."""
    if settings.backup_schedule_hours <= 0:
        return False
    parsed = normalize_db_url(settings.db_url)
    if parsed.get_backend_name() == "sqlite" and parsed.database in (None, "", ":memory:"):
        return False
    scope_session(session, None)
    latest = session.scalar(
        select(BackupRunRecord.created_at)
        .where(BackupRunRecord.status == "ok")
        .order_by(desc(BackupRunRecord.created_at))
        .limit(1)
    )
    if latest is None:
        return True
    return now - latest >= timedelta(hours=settings.backup_schedule_hours)


def run_managed_backup(
    session_factory: Callable[[], Session],
    settings: Settings,
    *,
    actor_email: str | None = None,
    encrypt: bool | None = None,
    run_restore_test: bool | None = None,
) -> BackupRunSummary:
    """Create a managed backup (encrypted by default), test restore if enabled, and prune old."""
    use_encrypt = settings.backup_encrypt if encrypt is None else encrypt
    do_test = settings.backup_test_restore if run_restore_test is None else run_restore_test
    now = datetime.now(UTC)
    run_id = str(uuid4())
    folder = backup_folder(settings)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    ext = ".tgbackup.enc" if use_encrypt else ".tgbackup"
    archive_path = (folder / f"trustgrid-{stamp}-{run_id[:8]}{ext}").resolve()

    encryption_key: tuple[int, bytes] | None = None
    decryption_keys: dict[int, bytes] | None = None
    if use_encrypt:
        with session_factory() as session:
            scope_session(session, None)
            mgr = KeyManager(settings)
            mgr.ensure_active_key(session, "backups", created_by=actor_email)
            active_ver, unwrapped = mgr.unwrap_all(session, "backups")
            encryption_key = (active_ver, unwrapped[active_ver])
            decryption_keys = unwrapped
            session.commit()

    manifest = create_backup(settings.db_url, archive_path, encryption_key=encryption_key)
    archive_size = archive_path.stat().st_size
    archive_sha = _file_sha256(archive_path)

    restore_tested = False
    restore_tested_at: datetime | None = None
    restore_status: str | None = None
    restore_error: str | None = None
    if do_test:
        restore_tested = True
        restore_tested_at = datetime.now(UTC)
        try:
            verify_restore(
                archive_path,
                decryption_keys=decryption_keys,
                pg_admin_url=settings.db_url if manifest.dialect == "postgresql" else None,
            )
            restore_status = "passed"
        except BackupError as err:
            restore_status = "failed"
            restore_error = str(err)[:500]
            log.error("backup_restore_test_failed", backup_id=run_id, error=restore_error)

    row = BackupRunRecord(
        id=run_id,
        archive_path=str(archive_path),
        encrypted=manifest.encrypted,
        key_version=manifest.key_version,
        size_bytes=archive_size,
        sha256=archive_sha,
        dialect=manifest.dialect,
        alembic_revision=manifest.alembic_revision,
        row_counts=manifest.row_counts,
        total_rows=sum(manifest.row_counts.values()),
        status="ok",
        error=None,
        restore_tested=restore_tested,
        restore_tested_at=restore_tested_at,
        restore_status=restore_status,
        restore_error=restore_error,
        created_by=actor_email,
        created_at=now,
    )
    with session_factory() as session:
        scope_session(session, None)
        session.add(row)
        session.commit()
        summary = _summary(row)

    prune_old_backups(settings, keep_path=archive_path)
    return summary


def verify_and_test_backup_run(
    session_factory: Callable[[], Session],
    settings: Settings,
    backup_id: str,
) -> BackupRunSummary:
    """Re-run automated restore verification for an existing managed backup (PLT-08)."""
    with session_factory() as session:
        scope_session(session, None)
        row = session.get(BackupRunRecord, backup_id)
        if row is None:
            raise NotFoundError(f"Backup run {backup_id} not found")
        archive_path = Path(row.archive_path)
        encrypted = row.encrypted
        dialect = row.dialect
        decryption_keys: dict[int, bytes] | None = None
        if encrypted:
            _active_ver, decryption_keys = KeyManager(settings).unwrap_all(session, "backups")

    tested_at = datetime.now(UTC)
    restore_status = "passed"
    restore_error: str | None = None
    try:
        verify_restore(
            archive_path,
            decryption_keys=decryption_keys,
            pg_admin_url=settings.db_url if dialect == "postgresql" else None,
        )
    except BackupError as err:
        restore_status = "failed"
        restore_error = str(err)[:500]

    with session_factory() as session:
        scope_session(session, None)
        row = session.get(BackupRunRecord, backup_id)
        if row is None:
            raise NotFoundError(f"Backup run {backup_id} not found")
        row.restore_tested = True
        row.restore_tested_at = tested_at
        row.restore_status = restore_status
        row.restore_error = restore_error
        session.commit()
        return _summary(row)
