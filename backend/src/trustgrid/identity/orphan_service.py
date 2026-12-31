"""Finding orphaned accounts across an estate (IDN-12).

Reads identities and the HR roster and judges with identity.orphans. The roster is per
organization: an account is only ever matched against the roster of its own organization, and an
organization with no roster is not judged at all (no data is not a finding).

Two ways in, one judgement: `scan_orphans` for the lists and the summary, `analyze_one` for one
identity's report and for the risk score.
"""

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.repositories import HrRepository, IdentityRepository
from trustgrid.db.tenancy import current_organization
from trustgrid.identity.orphans import (
    EXEMPT_CLASSES,
    OrphanAnalysis,
    OrphanFinding,
    Person,
    account_keys,
    analyze_orphan,
    person_keys,
)
from trustgrid.identity.privilege import AccountView, privileged_bases
from trustgrid.identity.standing_admin import is_break_glass
from trustgrid.schemas.identity import Identity


class Roster:
    """The people of every organization in scope, findable by email or login."""

    def __init__(self, records: Iterable[Any]) -> None:
        self.size = 0
        self.organizations: set[str] = set()
        self._by_key: dict[tuple[str, str], dict[str, Person]] = defaultdict(dict)
        for record in records:
            person = Person(
                record.employee_id,
                record.status,
                record.end_date,
                email=record.email,
                login=record.login,
                department=record.department,
            )
            self.size += 1
            self.organizations.add(record.organization_id)
            for key in person_keys(person):
                self._by_key[(record.organization_id, key)][record.employee_id] = person

    def match(self, organization_id: str, keys: Iterable[str]) -> list[Person]:
        found: dict[str, Person] = {}
        for key in keys:
            found.update(self._by_key.get((organization_id, key), {}))
        return [found[employee_id] for employee_id in sorted(found)]

    def loaded_for(self, organization_id: str) -> bool:
        return organization_id in self.organizations


def load_roster(session: Session) -> Roster:
    return Roster(HrRepository(session).all())


@dataclass(frozen=True, slots=True)
class OrphanRow:
    """One finding on one identity."""

    identity_id: str
    name: str
    external_id: str
    source: str
    enabled: bool
    privileged: bool
    department: str | None
    finding: OrphanFinding


@dataclass(frozen=True, slots=True)
class OrphanScan:
    rows: list[OrphanRow]
    applicable: int  # identities the check applies to (not machines or AI agents)
    roster_records: int
    roster_loaded: bool
    matched: int  # applicable identities some roster record names
    ambiguous: int  # of those, how many have records that disagree about leaving
    departed_enabled: int


def _judge(
    *,
    session: Session,
    settings: Settings,
    now: datetime,
    roster: Roster,
    identities: Mapping[str, Any],
    known_bases: Mapping[str, str | None] | None = None,
) -> dict[str, tuple[OrphanAnalysis, str | None, list[Person]]]:
    """identities: id -> a row with organization_id, source, external_id, name, enabled,
    identity_class, last_login and raw_attributes. Returns (analysis, privileged basis, people)."""
    break_glass_accounts = frozenset(settings.break_glass_accounts)
    if known_bases is not None:
        direct: dict[str, tuple[OrphanAnalysis, str | None, list[Person]]] = {}
        for identity_id, row in identities.items():
            cls = row.identity_class
            cls_value = cls.value if hasattr(cls, "value") else cls
            attrs = row.raw_attributes or {}
            matched_people = (
                []
                if cls_value in EXEMPT_CLASSES or not roster.loaded_for(row.organization_id)
                else roster.match(row.organization_id, account_keys(row.external_id, attrs))
            )
            basis = known_bases[identity_id]
            view = AccountView(row.source, row.external_id, row.name, attrs)
            analysis = analyze_orphan(
                identity_class=cls_value,
                enabled=row.enabled,
                last_login=row.last_login,
                privileged_basis=basis,
                break_glass=is_break_glass(view, break_glass_accounts),
                people=matched_people,
                roster_loaded=roster.loaded_for(row.organization_id),
                now=now,
            )
            direct[identity_id] = (analysis, basis if analysis.findings else None, matched_people)
        return direct

    views = {
        i: AccountView(r.source, r.external_id, r.name, r.raw_attributes or {})
        for i, r in identities.items()
    }
    people = {
        i: roster.match(r.organization_id, account_keys(r.external_id, r.raw_attributes or {}))
        for i, r in identities.items()
    }

    def analyze(identity_id: str, basis: str | None) -> OrphanAnalysis:
        row = identities[identity_id]
        cls = row.identity_class
        return analyze_orphan(
            identity_class=cls.value if hasattr(cls, "value") else cls,
            enabled=row.enabled,
            last_login=row.last_login,
            privileged_basis=basis,
            break_glass=is_break_glass(views[identity_id], break_glass_accounts),
            people=people[identity_id],
            roster_loaded=roster.loaded_for(row.organization_id),
            now=now,
        )

    first = {i: analyze(i, None) for i in identities}
    flagged = {i for i, a in first.items() if a.findings}
    bases = privileged_bases(session, settings, {i: views[i] for i in flagged}, now)
    result: dict[str, tuple[OrphanAnalysis, str | None, list[Person]]] = {}
    for identity_id, analysis in first.items():
        basis = bases.get(identity_id)
        result[identity_id] = (
            analyze(identity_id, basis) if identity_id in flagged else analysis,
            basis,
            people[identity_id],
        )
    return result


def scan_orphans(
    session: Session, settings: Settings, now: datetime, *, source: str | None = None
) -> OrphanScan:
    roster = load_roster(session)
    rows = {r.id: r for r in IdentityRepository(session).orphan_rows(source)}
    applicable = sum(1 for r in rows.values() if r.identity_class not in EXEMPT_CLASSES)
    if not roster.size:
        return OrphanScan([], applicable, 0, False, 0, 0, 0)
    judged = _judge(session=session, settings=settings, now=now, roster=roster, identities=rows)
    found: list[OrphanRow] = []
    matched = ambiguous = departed_enabled = 0
    for identity_id, (analysis, basis, people) in judged.items():
        if not analysis.applicable:
            continue
        matched += analysis.matched
        ambiguous += analysis.ambiguous
        row = rows[identity_id]
        department = next((p.department for p in people if p.department), None)
        for finding in analysis.findings:
            departed_enabled += finding.rule == "orphan.departed_active"
            found.append(
                OrphanRow(
                    identity_id,
                    row.name,
                    row.external_id,
                    row.source,
                    row.enabled,
                    basis is not None,
                    department,
                    finding,
                )
            )
    return OrphanScan(found, applicable, roster.size, True, matched, ambiguous, departed_enabled)


def analyses_for(
    session: Session,
    settings: Settings,
    identities: Sequence[Identity],
    now: datetime,
    bases: Mapping[str, str | None] | None = None,
) -> dict[str, OrphanAnalysis]:
    """The judgement of each of these identities (for the risk score). `bases` can be passed when
    their privilege evidence is known already."""
    scoped_org = current_organization(session)
    if scoped_org is not None:
        rows = {i.id: _row(i, scoped_org) for i in identities}
    else:
        organizations = IdentityRepository(session).organizations_for({i.id for i in identities})
        rows = {i.id: _row(i, organizations.get(i.id, "")) for i in identities}
    judged = _judge(
        session=session,
        settings=settings,
        now=now,
        roster=load_roster(session),
        identities=rows,
        known_bases=bases,
    )
    return {identity_id: analysis for identity_id, (analysis, _b, _p) in judged.items()}


@dataclass(frozen=True, slots=True)
class _IdentityRow:
    id: str
    organization_id: str
    source: str
    external_id: str
    name: str
    enabled: bool
    identity_class: Any
    last_login: datetime | None
    raw_attributes: dict[str, Any]


def _row(identity: Identity, organization_id: str) -> _IdentityRow:
    """An Identity shaped like the rows the scan reads."""
    return _IdentityRow(
        id=identity.id,
        organization_id=organization_id,
        source=identity.source,
        external_id=identity.external_id,
        name=identity.name,
        enabled=identity.enabled,
        identity_class=identity.identity_class,
        last_login=identity.last_login,
        raw_attributes=identity.raw_attributes,
    )


@dataclass(frozen=True)
class IdentityOrphan:
    analysis: OrphanAnalysis
    privileged_basis: str | None
    people: list[Person]


def analyze_one(
    session: Session,
    settings: Settings,
    identity: Identity,
    now: datetime,
    roster: Roster | None = None,
) -> IdentityOrphan:
    """The same judgement for one identity. `roster` can be passed to judge several."""
    roster = roster or load_roster(session)
    organization = IdentityRepository(session).organization_of(identity.id) or ""
    row = _row(identity, organization)
    analysis, basis, people = _judge(
        session=session, settings=settings, now=now, roster=roster, identities={identity.id: row}
    )[identity.id]
    return IdentityOrphan(analysis, basis, people)
