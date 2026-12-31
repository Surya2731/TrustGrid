"""Built-in operational self-health alerting checks (PLT-12)."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from sqlalchemy import desc, func, select, text
from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.models import BackgroundJobRecord, BackupRunRecord, CollectorRecord
from trustgrid.db.session import normalize_db_url
from trustgrid.db.tenancy import scope_session

AlertSeverity = Literal["warning", "critical"]
OverallHealth = Literal["ok", "warning", "critical"]


@dataclass(frozen=True)
class HealthAlert:
    code: str
    severity: AlertSeverity
    title: str
    detail: str
    value: float
    threshold: float


@dataclass(frozen=True)
class LiveOperationalMetrics:
    db_up: bool
    jobs_by_status_kind: dict[tuple[str, str], int]
    collectors_failing: int
    last_backup_age_seconds: float | None
    last_backup_restore_ok: bool | None


def collect_live_metrics(
    session: Session, *, now: datetime | None = None
) -> LiveOperationalMetrics:
    """Query lightweight operational counters from the database for Prometheus & health alerts."""
    moment = now or datetime.now(UTC)
    scope_session(session, None)
    try:
        session.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - DB down must produce db_up=0, never crash /metrics
        return LiveOperationalMetrics(False, {}, 0, None, None)

    jobs_map: dict[tuple[str, str], int] = {}
    job_rows = session.execute(
        select(
            BackgroundJobRecord.status,
            BackgroundJobRecord.kind,
            func.count(BackgroundJobRecord.id),
        ).group_by(BackgroundJobRecord.status, BackgroundJobRecord.kind)
    ).all()
    for status, kind, cnt in job_rows:
        jobs_map[(str(status), str(kind))] = int(cnt)

    failing_collectors = int(
        session.scalar(
            select(func.count(CollectorRecord.id)).where(
                CollectorRecord.enabled.is_(True),
                CollectorRecord.failures > 0,
            )
        )
        or 0
    )

    latest_bkp = session.scalar(
        select(BackupRunRecord)
        .where(BackupRunRecord.status == "ok")
        .order_by(desc(BackupRunRecord.created_at))
        .limit(1)
    )
    backup_age: float | None = None
    restore_ok: bool | None = None
    if latest_bkp is not None:
        backup_age = max(0.0, (moment - latest_bkp.created_at).total_seconds())
        if latest_bkp.restore_tested:
            restore_ok = latest_bkp.restore_status == "passed"

    return LiveOperationalMetrics(
        db_up=True,
        jobs_by_status_kind=jobs_map,
        collectors_failing=failing_collectors,
        last_backup_age_seconds=backup_age,
        last_backup_restore_ok=restore_ok,
    )


def evaluate_health_alerts(
    session: Session,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> tuple[OverallHealth, list[HealthAlert], LiveOperationalMetrics]:
    """Run built-in self-health rules and return ``(overall_status, alerts, live_metrics)``."""
    moment = now or datetime.now(UTC)
    metrics = collect_live_metrics(session, now=moment)
    alerts: list[HealthAlert] = []

    if not metrics.db_up:
        alerts.append(
            HealthAlert(
                code="db_unreachable",
                severity="critical",
                title="Database unreachable",
                detail="Health probe SELECT 1 failed.",
                value=0.0,
                threshold=1.0,
            )
        )
        return "critical", alerts, metrics

    # 1. Failed background jobs in the last 24 hours.
    since_24h = moment - timedelta(hours=24)
    failed_24h = int(
        session.scalar(
            select(func.count(BackgroundJobRecord.id)).where(
                BackgroundJobRecord.status == "failed",
                BackgroundJobRecord.updated_at >= since_24h,
            )
        )
        or 0
    )
    if failed_24h >= 1:
        sev: AlertSeverity = "critical" if failed_24h >= 10 else "warning"
        alerts.append(
            HealthAlert(
                code="failed_background_jobs",
                severity=sev,
                title="Background jobs failing",
                detail=f"{failed_24h} background job(s) failed in the last 24 hours.",
                value=float(failed_24h),
                threshold=1.0,
            )
        )

    # 2. Stalled queued jobs (queued > 15 minutes without being claimed).
    stalled_cutoff = moment - timedelta(minutes=15)
    stalled = int(
        session.scalar(
            select(func.count(BackgroundJobRecord.id)).where(
                BackgroundJobRecord.status == "queued",
                BackgroundJobRecord.created_at < stalled_cutoff,
            )
        )
        or 0
    )
    if stalled >= 1:
        alerts.append(
            HealthAlert(
                code="stalled_background_jobs",
                severity="warning",
                title="Background job queue stalled",
                detail=f"{stalled} job(s) have waited over 15 minutes without a worker.",
                value=float(stalled),
                threshold=1.0,
            )
        )

    # 3. Backup freshness & restore verification (skipped for in-memory test SQLite).
    parsed = normalize_db_url(settings.db_url)
    is_in_memory = parsed.get_backend_name() == "sqlite" and parsed.database in (
        None,
        "",
        ":memory:",
    )
    if settings.backup_schedule_hours > 0 and not is_in_memory:
        max_age_sec = settings.backup_schedule_hours * 3600 * 1.5
        if metrics.last_backup_age_seconds is None:
            alerts.append(
                HealthAlert(
                    code="backup_missing",
                    severity="warning",
                    title="No managed backup recorded",
                    detail="Scheduled backups are enabled but no completed backup exists yet.",
                    value=-1.0,
                    threshold=max_age_sec,
                )
            )
        elif metrics.last_backup_age_seconds > max_age_sec:
            alerts.append(
                HealthAlert(
                    code="backup_overdue",
                    severity="warning",
                    title="Managed backup is overdue",
                    detail=(
                        f"Last backup is {metrics.last_backup_age_seconds / 3600:.1f}h old "
                        f"(threshold {max_age_sec / 3600:.1f}h)."
                    ),
                    value=metrics.last_backup_age_seconds,
                    threshold=max_age_sec,
                )
            )

    if metrics.last_backup_restore_ok is False:
        alerts.append(
            HealthAlert(
                code="backup_restore_failed",
                severity="critical",
                title="Latest backup restore test failed",
                detail="Automated throwaway restore check failed on the most recent backup.",
                value=0.0,
                threshold=1.0,
            )
        )

    # 4. Collectors repeatedly failing (>= 3 consecutive failures).
    bad_collectors = int(
        session.scalar(
            select(func.count(CollectorRecord.id)).where(
                CollectorRecord.enabled.is_(True),
                CollectorRecord.failures >= 3,
            )
        )
        or 0
    )
    if bad_collectors >= 1:
        alerts.append(
            HealthAlert(
                code="collectors_failing",
                severity="warning",
                title="Telemetry collectors failing",
                detail=f"{bad_collectors} enabled collector(s) have 3+ consecutive failures.",
                value=float(bad_collectors),
                threshold=1.0,
            )
        )

    if any(a.severity == "critical" for a in alerts):
        overall: OverallHealth = "critical"
    elif alerts:
        overall = "warning"
    else:
        overall = "ok"
    return overall, alerts, metrics
