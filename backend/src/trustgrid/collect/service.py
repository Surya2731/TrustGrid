"""Connecting, changing and removing collectors, and the health of every source. The rules about
what an organization may fill in live here; the engine trusts what is stored."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import record
from trustgrid.auth.secret_box import SecretBox
from trustgrid.collect.health import SourceFacts, SourceHealth, assess
from trustgrid.collect.pack import Pack, packs
from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.db.collector_repository import CollectorRepository, SourceUse
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.ingest.normalize import zone_named
from trustgrid.schemas.collector import Collector, Transport
from trustgrid.schemas.event import SourceType

COVERAGE_DAYS = 30
# The kinds of log a defender expects to have. One with no recent events is a blind spot.
EXPECTED: tuple[tuple[SourceType, str], ...] = (
    (SourceType.IDP, "Identity provider"),
    (SourceType.CLOUD_AUDIT, "Cloud audit"),
    (SourceType.SAAS_AUDIT, "SaaS audit"),
    (SourceType.ENDPOINT, "Endpoint"),
    (SourceType.PROXY, "Web proxy"),
    (SourceType.HYPERVISOR, "Virtualization"),
)


def pack_named(pack_id: str) -> Pack:
    pack = packs().get(pack_id)
    if pack is None:
        raise NotFoundError("Collector pack not found")
    return pack


def _check_settings(pack: Pack, transport: Transport, given: Mapping[str, str]) -> dict[str, str]:
    if transport is Transport.FOLDER:
        if given:
            raise InvalidRequestError("A collector that reads files has no settings")
        return {}
    if pack.api is None:
        raise InvalidRequestError(f"{pack.name} is collected from files only")
    wanted = {s.name: s for s in pack.api.settings}
    unknown = sorted(set(given) - set(wanted))
    if unknown:
        raise InvalidRequestError(f"Unknown setting: {', '.join(unknown)[:100]}")
    clean: dict[str, str] = {}
    for name, setting in wanted.items():
        value = given.get(name, "").strip()
        if not setting.accepts(value):
            raise InvalidRequestError(f"{setting.label} must look like {setting.example}")
        clean[name] = value
    return clean


def _check_scopes(pack: Pack, scopes: list[str] | None) -> None:
    """Refuse a credential that is said to hold more than reading. The engine checks again with
    what the vendor says it holds, where the vendor does say."""
    if pack.api is None or not scopes:
        return
    excess = [s for s in scopes if not pack.api.is_read_only(s)]
    if excess:
        raise InvalidRequestError(
            f"A collector may only hold read-only access, not {', '.join(excess)[:100]}. "
            f"It needs: {', '.join(pack.api.scopes)}"
        )


def _check_zone(name: str) -> str:
    if zone_named(name) is None:
        raise InvalidRequestError("Unknown time zone: use an IANA name such as Europe/Paris")
    return name


class CollectorService:
    def __init__(self, session: Session, box: SecretBox) -> None:
        self._session = session
        self._box = box
        self._repository = CollectorRepository(session)

    def get(self, collector_id: str) -> Collector:
        found = self._repository.get(collector_id)
        if found is None:
            raise NotFoundError("Collector not found")
        return found

    def create(
        self,
        *,
        pack_id: str,
        name: str,
        source_id: str,
        transport: Transport,
        settings: Mapping[str, str],
        credential: str | None,
        scopes: list[str] | None,
        interval_minutes: int | None,
        time_zone: str,
        now: datetime,
    ) -> Collector:
        pack = packs().get(pack_id)
        if pack is None:
            raise InvalidRequestError("Unknown collector pack: see GET /collector-packs")
        clean = _check_settings(pack, transport, settings)
        _check_scopes(pack, scopes)
        if (transport is Transport.API) != bool(credential):
            raise InvalidRequestError(
                "Reading from the API needs a credential"
                if transport is Transport.API
                else "A collector that reads files has no credential"
            )
        created = self._repository.add(
            Collector(
                organization_id=organization_for_insert(self._session),
                name=name,
                pack_id=pack_id,
                source_id=source_id,
                transport=transport,
                interval_minutes=interval_minutes or pack.interval_minutes,
                time_zone=_check_zone(time_zone),
                settings=clean,
                next_run_at=now,
            ),
            self._box.seal(credential) if credential else None,
        )
        record(
            self._session,
            "collector.created",
            target_type="collector",
            target_id=created.id,
            after={
                "name": name,
                "pack": pack_id,
                "source_id": source_id,
                "transport": transport,
                "settings": clean,
                "interval_minutes": created.interval_minutes,
            },
        )
        return created

    def change(self, collector_id: str, given: Mapping[str, Any], now: datetime) -> Collector:
        """`given` holds only what the caller sent."""
        current = self.get(collector_id)
        pack = pack_named(current.pack_id)
        values: dict[str, Any] = {
            k: given[k] for k in ("name", "enabled", "interval_minutes") if k in given
        }
        if "time_zone" in given:
            values["time_zone"] = _check_zone(given["time_zone"])
        if "settings" in given:
            values["settings"] = _check_settings(pack, current.transport, given["settings"])
        _check_scopes(pack, given.get("scopes"))
        before = {k: getattr(current, k) for k in values}
        after = dict(values)
        if given.get("credential"):
            if current.transport is not Transport.API:
                raise InvalidRequestError("A collector that reads files has no credential")
            values["credential_sealed"] = self._box.seal(given["credential"])
            after["credential_replaced"] = True
        if {"settings", "credential_sealed"} & set(values) or given.get("enabled"):
            # Something was fixed: do not make them wait out the back-off.
            values |= {"next_run_at": now, "failures": 0, "last_status": None, "last_error": None}
        elif "interval_minutes" in values and current.last_run_at is not None:
            values["next_run_at"] = current.last_run_at + timedelta(
                minutes=values["interval_minutes"]
            )
        self._repository.change(collector_id, values)
        record(
            self._session,
            "collector.updated",
            target_type="collector",
            target_id=collector_id,
            before=before,
            after=after,
        )
        self._session.expire_all()
        return self.get(collector_id)

    def delete(self, collector_id: str) -> None:
        current = self.get(collector_id)
        self._repository.delete(collector_id)
        record(
            self._session,
            "collector.deleted",
            target_type="collector",
            target_id=collector_id,
            before={
                "name": current.name,
                "pack": current.pack_id,
                "source_id": current.source_id,
            },
        )


# Source health ----------------------------------------------------------------------------------
@dataclass(frozen=True)
class SourceReport:
    organization_id: str
    source_id: str
    source_type: SourceType
    events: int
    last_event_at: datetime | None
    lag_minutes: int | None
    collector: Collector | None
    health: SourceHealth


@dataclass(frozen=True)
class Coverage:
    source_type: SourceType
    label: str
    covered: bool
    sources: list[str]
    packs: list[str]  # the packs that would fill the gap


def _report(use: SourceUse | None, collector: Collector | None, now: datetime) -> SourceReport:
    pack = packs().get(collector.pack_id) if collector else None
    last = use.last_event_at if use else None
    facts = SourceFacts(last_event_at=last, days=use.days if use else ())
    limits: dict[str, int] = {}
    if collector is not None:
        facts = SourceFacts(
            last_event_at=last,
            days=facts.days,
            collected=True,
            enabled=collector.enabled,
            failures=collector.failures,
            last_status=collector.last_status,
            last_error=collector.last_error,
            lag_minutes=collector.lag_minutes,
        )
    if pack is not None:
        limits = {
            "silent_after_hours": pack.silent_after_hours,
            "max_lag_minutes": pack.max_lag_minutes,
        }
    if use is not None:
        organization_id, source_id, kind = use.organization_id, use.source_id, use.source_type
    else:
        assert collector is not None  # noqa: S101 # nosec B101 - one of the two is always there
        organization_id, source_id = collector.organization_id, collector.source_id
        kind = pack.source_type.value if pack else SourceType.IDP.value
    return SourceReport(
        organization_id=organization_id,
        source_id=source_id,
        source_type=SourceType(kind),
        events=use.events if use else 0,
        last_event_at=last,
        lag_minutes=collector.lag_minutes if collector else None,
        collector=collector,
        health=assess(facts, now, **limits),
    )


def source_health(session: Session, now: datetime) -> tuple[list[SourceReport], list[Coverage]]:
    """Every source with events or a collector, worst first, and which kinds of log are missing."""
    repository = CollectorRepository(session)
    collectors = {(c.organization_id, c.source_id): c for c in repository.list_all()}
    reports = []
    for use in repository.sources(now):
        found = collectors.pop((use.organization_id, use.source_id), None)
        reports.append(_report(use, found, now))
    reports.extend(_report(None, collector, now) for collector in collectors.values())
    reports.sort(key=lambda r: (not r.health.needs_attention, r.source_id, r.organization_id))

    recent = now - timedelta(days=COVERAGE_DAYS)
    coverage = []
    for kind, label in EXPECTED:
        live = sorted(
            {
                r.source_id
                for r in reports
                if r.source_type is kind and r.last_event_at and r.last_event_at >= recent
            }
        )
        coverage.append(
            Coverage(
                source_type=kind,
                label=label,
                covered=bool(live),
                sources=live,
                packs=[p.id for p in packs().values() if p.source_type is kind],
            )
        )
    return reports, coverage


def health_of(session: Session, now: datetime) -> dict[str, SourceHealth]:
    """The health of each collector's source, by collector id."""
    reports, _ = source_health(session, now)
    return {r.collector.id: r.health for r in reports if r.collector is not None}
