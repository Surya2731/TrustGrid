"""Demo collectors (TEL-12, TEL-17): the demo's log files arrive through real collectors, and a
few more show what trouble looks like: a source that went quiet, a credential the vendor refused, a
live connector that is blocked because outbound calls are off, and one that is paused.
"""

from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from trustgrid.collect.engine import collect_now
from trustgrid.collect.pack import packs
from trustgrid.collect.readers import Batch
from trustgrid.datagen.demo_logs import ATTACK_SOURCES, DemoLogFile
from trustgrid.db.collector_repository import CollectorRepository
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.schemas.collector import Collector, CollectorRun, RunStatus, Transport, Trigger

QUIET_SOURCE = "demo-proxy-branch"
REFUSED_SOURCE = "demo-github-live"
BLOCKED_SOURCE = "demo-entra-live"
PAUSED_SOURCE = "demo-okta-old"
_EARLIER_RUNS = 6


def quiet_proxy_log(now: datetime) -> bytes:
    """Ten days of a branch office's proxy that stopped three days ago."""
    lines = []
    for day in range(3, 13):
        for n in range(4):
            stamp = (now - timedelta(days=day, minutes=90 * n)).timestamp()
            lines.append(
                f"{stamp:.3f} {30 + n} 10.8.0.{20 + n} TCP_MISS/200 {900 + 11 * n} GET "
                "http://intranet.example.test/ noah.kim HIER_DIRECT/203.0.113.9 text/html"
            )
    return "\n".join(lines).encode()


def _add(
    session: Session, now: datetime, pack_id: str, name: str, source_id: str, **more: object
) -> Collector:
    values: dict[str, object] = {
        "organization_id": organization_for_insert(session),
        "name": name,
        "pack_id": pack_id,
        "source_id": source_id,
        "transport": Transport.FOLDER,
        "interval_minutes": packs()[pack_id].interval_minutes,
        "synthetic": True,
        "next_run_at": now + timedelta(hours=6),
        **more,
    }
    return CollectorRepository(session).add(Collector.model_validate(values), None)


def _history(
    session: Session, collector: Collector, now: datetime, *, status: RunStatus, **more: object
) -> None:
    """Earlier runs, one per interval, that found nothing or failed the same way."""
    repository = CollectorRepository(session)
    for n in range(_EARLIER_RUNS, 0, -1):
        started = now - timedelta(minutes=collector.interval_minutes * n)
        run = {
            "collector_id": collector.id,
            "trigger": Trigger.SCHEDULE,
            "status": status,
            "started_at": started,
            "finished_at": started + timedelta(seconds=1),
            **more,
        }
        repository.add_run(CollectorRun.model_validate(run), collector.organization_id)


def _trouble(
    session: Session, collector: Collector, now: datetime, status: RunStatus, code: str, error: str
) -> None:
    _history(session, collector, now, status=status, error_code=code, error=error)
    CollectorRepository(session).change(
        collector.id,
        {
            "last_run_at": now - timedelta(minutes=collector.interval_minutes),
            "last_status": status.value,
            "last_error": error,
            "failures": _EARLIER_RUNS,
        },
    )


def load_demo_collectors(session: Session, logs: list[DemoLogFile], now: datetime) -> None:
    """Every ordinary log file through its own collector. The attack files stay plain uploads, so
    sources without a collector show up too. The caller commits."""
    by_parser = {pack.parser: pack for pack in packs().values()}
    for log in logs:
        if log.source_id in ATTACK_SOURCES.values():
            continue
        pack = by_parser[log.parser]
        collector = _add(session, now, pack.id, pack.name, log.source_id)
        _history(session, collector, now, status=RunStatus.EMPTY)
        collect_now(session, collector, [Batch("demo", log.data)], now)

    quiet = _add(session, now, "squid-proxy", "Branch office proxy", QUIET_SOURCE)
    collect_now(session, quiet, [Batch("demo", quiet_proxy_log(now))], now - timedelta(days=3))
    _history(session, quiet, now, status=RunStatus.EMPTY)
    CollectorRepository(session).change(  # it still runs on time and finds nothing
        quiet.id,
        {
            "last_run_at": now - timedelta(minutes=quiet.interval_minutes),
            "last_success_at": now - timedelta(minutes=quiet.interval_minutes),
            "last_status": RunStatus.EMPTY.value,
            "next_run_at": now + timedelta(hours=6),
        },
    )

    refused = _add(
        session,
        now,
        "github-audit",
        "GitHub (live)",
        REFUSED_SOURCE,
        transport=Transport.API,
        settings={"organization": "example-org"},
    )
    _trouble(
        session,
        refused,
        now,
        RunStatus.FAILED,
        "credential_refused",
        "The vendor refused the credential or settings",
    )
    guid = "00000000-0000-4000-8000-00000000000{}"
    live = _add(
        session,
        now,
        "entra-signin",
        "Entra sign-ins (live)",
        BLOCKED_SOURCE,
        transport=Transport.API,
        settings={"tenant_id": guid.format(1), "client_id": guid.format(2)},
    )
    _trouble(
        session,
        live,
        now,
        RunStatus.BLOCKED,
        "outbound_off",
        "Outbound calls are switched off for this installation (TRUSTGRID_ALLOW_EXTERNAL_CALLS)",
    )
    _add(session, now, "okta", "Okta (old tenant)", PAUSED_SOURCE, enabled=False)
