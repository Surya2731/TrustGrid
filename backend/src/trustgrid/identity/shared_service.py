"""Finding shared and generic accounts across an estate (IDN-08).

Reads identities (names, class) and sign-in events, and judges with identity.shared. Events name
the actor by login (`actor_id`), not by identity id, so an event is matched to an identity only
when exactly one identity holds that login: with the same login in two sources there is no way to
tell whose event it is, and guessing could blame the wrong account.
"""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.repositories import EventRepository, IdentityRepository
from trustgrid.identity.privilege import AccountView, privileged_bases
from trustgrid.identity.shared import (
    EXEMPT_CLASSES,
    SharedAnalysis,
    SharedFinding,
    analyze_shared,
    generic_match,
)
from trustgrid.identity.standing_admin import is_break_glass
from trustgrid.schemas.identity import Identity


@dataclass(frozen=True)
class SharedRow:
    """One finding on one identity."""

    identity_id: str
    name: str
    external_id: str
    source: str
    enabled: bool
    privileged: bool
    finding: SharedFinding


@dataclass(frozen=True)
class SharedScan:
    rows: list[SharedRow]
    applicable: int  # identities the checks apply to (not machines or AI agents)
    with_host_data: int  # of those, how many have interactive sign-ins with a device to judge


def _options(settings: Settings) -> dict[str, Any]:
    return {
        "extra_generic": frozenset(settings.generic_names),
        "threshold": settings.shared_hosts_threshold,
        "window_hours": settings.shared_hosts_window_hours,
        "lookback_days": settings.shared_lookback_days,
    }


def scan_shared(
    session: Session,
    settings: Settings,
    now: datetime,
    *,
    source: str | None = None,
    counts: bool = True,
    bases: Mapping[str, str | None] | None = None,
) -> SharedScan:
    """`counts=False` leaves `with_host_data` at 0, for a caller that only wants the findings: it
    takes a second look at every sign-in of the period."""
    since = now - timedelta(days=settings.shared_lookback_days)
    options = _options(settings)
    identities = IdentityRepository(session)
    events = EventRepository(session)

    everyone = identities.name_rows()  # all sources: a login held twice is ambiguous
    holders: dict[tuple[str, str], int] = defaultdict(int)  # per organization
    for row in everyone:
        holders[(row.organization_id, row.external_id)] += 1
    in_scope = [r for r in everyone if (source is None or r.source == source)]
    applicable = [r for r in in_scope if r.identity_class not in EXEMPT_CLASSES]

    with_events = events.actors_with_interactive_logins(since, now) if counts else set()
    with_host_data = sum(
        1
        for r in applicable
        if holders[(r.organization_id, r.external_id)] == 1
        and (r.organization_id, r.external_id) in with_events
    )

    extra = options["extra_generic"]
    generic_hits = {r.id for r in applicable if generic_match(r.name, r.external_id, extra)}
    busy = set(
        events.actors_on_many_devices(since, now, options["threshold"])
    )  # actors worth a closer look
    logins = events.interactive_logins(sorted(busy), since, now)
    host_hits = {
        r.id: logins[(r.organization_id, r.external_id)]
        for r in applicable
        if (r.organization_id, r.external_id) in logins
        and holders[(r.organization_id, r.external_id)] == 1
    }

    candidate_ids = generic_hits | set(host_hits)
    rows_by_id = {r.id: r for r in applicable if r.id in candidate_ids}
    if not rows_by_id:
        return SharedScan([], len(applicable), with_host_data)

    attributes = identities.attributes_for(set(rows_by_id))
    accounts = {
        i: AccountView(r.source, r.external_id, r.name, attributes.get(i, {}))
        for i, r in rows_by_id.items()
    }
    if bases is None or not set(rows_by_id).issubset(bases):
        bases = privileged_bases(session, settings, accounts, now)
    break_glass_accounts = frozenset(settings.break_glass_accounts)

    found: list[SharedRow] = []
    for identity_id, row in rows_by_id.items():
        analysis = analyze_shared(
            name=row.name,
            external_id=row.external_id,
            identity_class=row.identity_class,
            enabled=row.enabled,
            privileged_basis=bases[identity_id],
            break_glass=is_break_glass(accounts[identity_id], break_glass_accounts),
            logins=host_hits.get(identity_id, []),
            **options,
        )
        found.extend(
            SharedRow(
                identity_id,
                row.name,
                row.external_id,
                row.source,
                row.enabled,
                bases[identity_id] is not None,
                finding,
            )
            for finding in analysis.findings
        )
    return SharedScan(found, len(applicable), with_host_data)


@dataclass(frozen=True)
class IdentityShared:
    analysis: SharedAnalysis
    privileged_basis: str | None
    host_data_ambiguous: bool


def analyze_one(
    session: Session, settings: Settings, identity: Identity, now: datetime
) -> IdentityShared:
    """The same judgement for one identity."""
    return analyze_few(session, settings, [identity], now)[identity.id]


def analyze_few(
    session: Session,
    settings: Settings,
    identities: Sequence[Identity],
    now: datetime,
    bases: Mapping[str, str | None] | None = None,
) -> dict[str, IdentityShared]:
    """The same judgement for a page of identities, by id, without reading the whole estate.
    `bases` can be passed when their privilege evidence is known already."""
    options = _options(settings)
    classes = {i.id: i.identity_class.value if i.identity_class else None for i in identities}
    applicable = [i for i in identities if classes[i.id] not in EXEMPT_CLASSES]
    keys: dict[str, tuple[str, str]] = {}
    holders: dict[tuple[str, str], int] = {}
    logins: dict[tuple[str, str], list[tuple[datetime, str]]] = {}
    if applicable:
        repository = IdentityRepository(session)
        organizations = repository.organizations_for({i.id for i in applicable})
        keys = {i.id: (organizations.get(i.id, ""), i.external_id) for i in applicable}
        holders = repository.holders({i.external_id for i in applicable})
        since = now - timedelta(days=settings.shared_lookback_days)
        single = sorted({key for key in keys.values() if holders.get(key, 0) <= 1})
        logins = EventRepository(session).interactive_logins(single, since, now)
        if bases is None:
            bases = privileged_bases(session, settings, {i.id: i for i in applicable}, now)
    break_glass_accounts = frozenset(settings.break_glass_accounts)

    found: dict[str, IdentityShared] = {}
    for identity in identities:
        key = keys.get(identity.id)  # None: the checks do not apply to its class
        basis = bases[identity.id] if key and bases is not None else None
        analysis = analyze_shared(
            name=identity.name,
            external_id=identity.external_id,
            identity_class=classes[identity.id],
            enabled=identity.enabled,
            privileged_basis=basis,
            break_glass=key is not None and is_break_glass(identity, break_glass_accounts),
            logins=logins.get(key, []) if key else [],
            **options,
        )
        ambiguous = key is not None and holders.get(key, 0) > 1
        found[identity.id] = IdentityShared(analysis, basis, ambiguous)
    return found
