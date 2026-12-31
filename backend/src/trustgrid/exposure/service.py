"""The answers for remote tools, infrastructure and people risk (TRM-11, TRM-12, IDN-13). The
session decides which organizations are visible. Nothing here commits."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.db.exposure_repository import (
    EndpointRepository,
    InfrastructureRepository,
    PeopleRepository,
)
from trustgrid.db.models import InfraAssetRecord, PersonRecord
from trustgrid.db.reference_repository import ReferenceRepository
from trustgrid.detect.lists import Listed
from trustgrid.exposure.infrastructure import KINDS, Asset, Finding, findings_of
from trustgrid.exposure.people import LEVELS, Judgement, Person, judge
from trustgrid.exposure.remote_catalog import find_by_image, find_by_product
from trustgrid.exposure.remote_tools import LIST, ToolOnHost, Use, tools_on_hosts


# Remote tools (TRM-11) --------------------------------------------------------------------------
@dataclass(frozen=True)
class RemoteTools:
    items: list[ToolOnHost]
    approved: int
    unapproved: int
    hosts_seen: int
    truncated: bool


def remote_tools(session: Session, *, days: int, limit: int, now: datetime) -> RemoteTools:
    repository = EndpointRepository(session)
    since = now - timedelta(days=days)
    ran, installed = repository.programs(since)
    images = {image: tool for image in ran if (tool := find_by_image(image))}
    products = {name: tool for name in installed if (tool := find_by_product(name))}
    events, truncated = repository.uses(images, products, since, limit)
    uses = []
    for e in events:
        was_installed = e.action == "software_installed"
        tool = products.get(e.target_id or "") if was_installed else images.get(e.image or "")
        if tool is not None:
            uses.append(
                Use(e.organization_id, e.device_id, tool, e.ts, e.actor_name, was_installed)
            )
    approved: dict[str, list[Listed]] = defaultdict(list)
    for entry in ReferenceRepository(session).entries(LIST):
        approved[entry.organization_id].append(entry)
    items = tools_on_hosts(uses, approved)
    refused = sum(t.status == "unapproved" for t in items)
    return RemoteTools(items, len(items) - refused, refused, repository.hosts(since), truncated)


# Infrastructure (TRM-12) ------------------------------------------------------------------------
@dataclass(frozen=True)
class AssetView:
    record: InfraAssetRecord
    last_event_at: datetime | None
    findings: list[Finding]


@dataclass(frozen=True)
class Assets:
    items: list[AssetView]
    by_kind: dict[str, int]
    without_owner: int
    without_logs: int


class _Devices:
    """What one log source says about the devices it hears from."""

    def __init__(self, devices: dict[str | None, datetime]) -> None:
        self.newest = max(devices.values(), default=None)
        self._names = {name: at for name, at in devices.items() if name is not None}
        self._short: dict[str, datetime] = {}  # without the domain: esx-1.corp.example is esx-1
        for name, at in self._names.items():
            short = _without_domain(name)
            if short != name:
                self._short[short] = max(at, self._short.get(short, at))

    def last_of(self, name: str, address: str | None) -> datetime | None:
        """The newest event of a device. The time of the whole source only counts when the source
        never says which device an event is from: otherwise a silent device would hide behind its
        neighbours."""
        if not self._names:
            return self.newest
        full = name.strip().lower()
        short = _without_domain(full)
        seen = [
            self._names.get(full),
            self._names.get((address or "").strip().lower()),
            self._names.get(short) if short != full else self._short.get(full),
        ]
        return max((at for at in seen if at is not None), default=None)


def _without_domain(name: str) -> str:
    first = name.split(".", 1)[0]
    return name if first.isdigit() else first  # an address stays whole


def infrastructure(session: Session, *, kind: str | None, now: datetime) -> Assets:
    """The assets of one kind, or all. The numbers next to them always count every asset."""
    repository = InfrastructureRepository(session)
    records = repository.all()
    last = repository.last_events({r.log_source_id for r in records if r.log_source_id})
    by_source = {key: _Devices(devices) for key, devices in last.items()}
    nothing = _Devices({})
    views = []
    for r in records:
        heard = by_source.get((r.organization_id, r.log_source_id or ""), nothing)
        seen = heard.last_of(r.name, r.address)
        asset = Asset(
            name=r.name,
            kind=r.kind,
            owner=r.owner,
            internet_facing=r.internet_facing,
            log_source_id=r.log_source_id,
            last_event_at=seen,
            source_last_event_at=heard.newest,
            known_exploited=tuple(r.known_exploited),
            controls=tuple(r.controls),
        )
        views.append(AssetView(r, seen, findings_of(asset, now)))
    counts = Counter(r.kind for r in records)
    codes = Counter(f.code for v in views for f in v.findings)
    return Assets(
        [v for v in views if kind in (None, v.record.kind)],
        {k: counts[k] for k in KINDS if counts[k]},
        codes["no_owner"],
        codes["no_logs"],
    )


# People (IDN-13) --------------------------------------------------------------------------------
@dataclass(frozen=True)
class PersonView:
    record: PersonRecord
    judgement: Judgement


@dataclass(frozen=True)
class People:
    items: list[PersonView]
    total: int
    by_level: dict[str, int]


def _judged(rows: Iterable[Any], now: datetime) -> dict[str, tuple[str, Judgement]]:
    people = [
        Person(
            r.id, r.organization_id, r.reference, r.claimed_country, r.seen_country, r.timezone,
            r.uses_vpn, r.device_fingerprint, r.phone_fingerprint, r.payment_fingerprint,
            r.resume_fingerprint,
        )
        for r in rows
    ]  # fmt: skip
    judged = judge(people, now)
    return {p.id: (p.reference, judged[p.id]) for p in people}


def people_risk(
    session: Session, *, level: str | None, page: int, page_size: int, now: datetime
) -> People:
    """Everybody, the most signs first. The numbers per level always count everybody."""
    if level is not None and level not in LEVELS:
        raise InvalidRequestError(f"level must be one of: {', '.join(LEVELS)}")
    judged = _judged(PeopleRepository(session).for_judgement(), now)
    counts = Counter(j.level for _, j in judged.values())
    chosen = [(i, ref, j) for i, (ref, j) in judged.items() if level in (None, j.level)]
    chosen.sort(key=lambda c: (LEVELS.index(c[2].level), -c[2].score, c[1], c[0]))
    shown = chosen[(page - 1) * page_size : page * page_size]
    records = PeopleRepository(session).by_ids([i for i, _, _ in shown])
    return People(
        [PersonView(r, judged[r.id][1]) for r in records],
        len(chosen),
        {name: counts[name] for name in LEVELS},
    )


def review_person(
    session: Session, person_id: str, *, review: str, note: str, by: str, now: datetime
) -> tuple[PersonView, str]:
    """Write down what a person decided. Returns the record, and the decision before this one."""
    text = note.strip()
    if not text or not all(c.isprintable() or c in "\n\t" for c in text):
        raise InvalidRequestError("The note is empty or holds characters that cannot be shown")
    repository = PeopleRepository(session)
    record = repository.get(person_id)
    if record is None:
        raise NotFoundError("Person not found")
    judged = _judged(repository.like(record), now).get(record.id)  # before anything is written
    before = record.review
    if judged is None or not repository.decide(
        record, {"review": review, "review_note": text, "reviewed_by": by, "reviewed_at": now}
    ):
        raise NotFoundError("Person not found")  # deleted or replaced a moment ago
    return PersonView(record, judged[1]), before
