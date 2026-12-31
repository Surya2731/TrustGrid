"""Applications, their packages and what is wrong with them (TRM-06, TRM-07, TRM-08).

Findings are never stored: they are worked out on every read from the packages and the advisories
known at that moment. To keep that quick, only packages that some advisory names are read, through
the index on ecosystem and name. The session decides which organizations are visible.
"""

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.db.models import SupplyProjectRecord
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.repositories import EventRepository
from trustgrid.db.supply_repository import SupplyRepository
from trustgrid.supply.advisories import (
    Advisory,
    Catalog,
    catalog_for,
    describe_affected,
    fixed_in,
    in_words,
)
from trustgrid.supply.changes import changes_between
from trustgrid.supply.matching import Match, match_all, match_package, match_version
from trustgrid.supply.model import (
    DIRECT_ONLY,
    SEVERITIES,
    AdvisoryKind,
    Manifest,
    Package,
    Problem,
    Severity,
)
from trustgrid.supply.names import allowed_versions, canonical, clean, pip_name, valid_name
from trustgrid.supply.review import dependency_events
from trustgrid.supply.versions import (
    Ecosystem,
    contains,
    is_exact,
    same_version,
    version_key,
    without_local,
)

_HOLDS: dict[str, tuple[Ecosystem, ...]] = {
    "requirements": ("pypi",),
    "package_lock": ("npm",),
    "package_json": ("npm",),
    "cyclonedx": ("pypi", "npm"),
}
_KEPT_PROBLEMS = 100  # stored with the project; the rest are counted
_SHOWN_GAPS = 3  # in one message
Verdict = Literal["affected", "maybe", "in_use", "clear", "unknown"]


# The answers. Their fields have the names the API uses (api/schemas_supply.py). -----------------
@dataclass(frozen=True)
class ProjectView:
    id: str
    organization_id: str
    name: str
    manifest: str
    kind: str
    ecosystem: str | None
    owner: str | None
    packages: int
    direct: int
    unpinned: int
    findings: int
    worst_severity: Severity | None
    updated_at: datetime
    synthetic: bool
    complete: bool
    incomplete_reason: str | None
    problem_count: int
    problems: list[dict[str, Any]]


@dataclass(frozen=True)
class FindingView:
    project_id: str
    project: str
    organization_id: str
    owner: str | None
    advisory_id: str
    aliases: tuple[str, ...]
    kind: AdvisoryKind
    severity: Severity
    title: str
    fixed_in: str | None
    certain: bool
    package: Package


@dataclass(frozen=True)
class ProjectList:
    items: list[ProjectView]
    packages: int
    affected_projects: int
    advisory_problems: int


@dataclass(frozen=True)
class Imported:
    project: ProjectView
    replaced: bool
    problems: list[Problem]


@dataclass(frozen=True)
class AffectedPackageView:
    project_id: str
    project: str
    organization_id: str
    organization: str
    owner: str | None
    certain: bool
    advisory_ids: tuple[str, ...]
    package: Package


@dataclass(frozen=True)
class AdvisoryView:
    id: str
    aliases: tuple[str, ...]
    ecosystem: Ecosystem
    package: str
    kind: AdvisoryKind
    severity: Severity
    title: str
    affected: str
    fixed_in: str | None


@dataclass(frozen=True)
class Affected:
    affected: bool
    message: str
    projects_checked: int
    verdict: Verdict
    projects_incomplete: int
    advisory_problems: int
    advisories: list[AdvisoryView] = field(default_factory=list)
    items: list[AffectedPackageView] = field(default_factory=list)


def _count(number: int, one: str, many: str | None = None) -> str:
    return f"{number:,} {one if number == 1 else many or one + 's'}"


def _finding(project: SupplyProjectRecord, package: Package, match: Match) -> FindingView:
    a = match.advisory
    return FindingView(
        project.id, project.name, project.organization_id, project.owner, a.id, a.aliases, a.kind,
        a.severity, a.title, match.fixed_in, match.certain, package,
    )  # fmt: skip


def _order(f: FindingView) -> tuple[object, ...]:
    """Worst first; what is certain before what may be; then by name so pages are stable."""
    p = f.package
    return (
        SEVERITIES.index(f.severity), not f.certain, f.kind != "malicious", f.project.casefold(),
        f.project_id, p.name, p.version or "", p.requirement, f.advisory_id,
    )  # fmt: skip


def _view(
    project: SupplyProjectRecord,
    counts: tuple[int, int, int, set[str]],
    findings: Sequence[FindingView],
) -> ProjectView:
    packages, direct, unpinned, ecosystems = counts
    held = _HOLDS[project.kind]
    only = held[0] if len(held) == 1 else next(iter(ecosystems)) if len(ecosystems) == 1 else None
    return ProjectView(
        id=project.id,
        organization_id=project.organization_id,
        name=project.name,
        manifest=project.manifest,
        kind=project.kind,
        ecosystem=only,
        owner=project.owner,
        packages=packages,
        direct=direct,
        unpinned=unpinned,
        findings=len(findings),
        worst_severity=min((f.severity for f in findings), key=SEVERITIES.index, default=None),
        updated_at=project.updated_at,
        synthetic=project.synthetic,
        complete=_complete(project),
        incomplete_reason=_incomplete_reason(project),
        problem_count=project.problem_count,
        problems=project.problems,
    )


def _counts(packages: Sequence[Package]) -> tuple[int, int, int, set[str]]:
    return (
        len(packages),
        sum(p.direct for p in packages),
        sum(not p.pinned for p in packages),
        {p.ecosystem for p in packages},
    )


def _text(value: str, what: str) -> str:
    """A name somebody typed: trimmed, and refused when it holds characters that do not show."""
    text = value.strip()
    if not text or not text.isprintable():
        raise InvalidRequestError(f"The {what} is empty or holds characters that cannot be shown")
    return text


def _existing(repository: SupplyRepository, project_id: str) -> SupplyProjectRecord:
    project = repository.get(project_id)
    if project is None:
        raise NotFoundError("Project not found")
    return project


def store_manifest(
    session: Session,
    manifest: Manifest,
    *,
    name: str,
    filename: str,
    owner: str | None,
    now: datetime,
    synthetic: bool = False,
) -> tuple[SupplyProjectRecord, bool]:
    """Store a list that was read, in place of the project's earlier one (True: there was one).
    Without an owner the earlier one is kept; a blank owner clears it. The caller commits.

    What is new since the earlier list is remembered, and told to the rules as events (TRM-09).
    A first list is only a starting point, and so is one of another kind: a lockfile after a
    package.json names hundreds of packages that were there all along."""
    repository = SupplyRepository(session)
    earlier = repository.named_here(name)
    baseline = earlier is None or earlier.kind != manifest.kind
    before = [] if earlier is None or baseline else repository.packages_of(earlier.id)
    changes = [] if baseline else changes_between(before, manifest.packages)
    project, replaced = repository.replace(
        name=name,
        manifest=filename,
        kind=manifest.kind,
        owner=(owner or "").strip() or None,
        keep_owner=owner is None,
        packages=[*manifest.packages, *([manifest.own] if manifest.own else [])],
        problems=[p for p in manifest.problems if p.left_out][:_KEPT_PROBLEMS],
        problem_count=manifest.problem_count,
        synthetic=synthetic,
        now=now,
    )
    repository.save_changes(project, changes, now, baseline=baseline)
    EventRepository(session).insert_new(
        dependency_events(name, project.id, manifest.packages, changes, now, synthetic=synthetic)
    )
    return project, replaced


def delete_project(session: Session, project_id: str) -> dict[str, str]:
    """Forget a project and its packages. Returns what it was, for the audit log. The caller
    commits."""
    repository = SupplyRepository(session)
    project = _existing(repository, project_id)
    before = {"name": project.name, "manifest": project.manifest}
    repository.delete(project_id)
    return before


class SupplyService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._repository = SupplyRepository(session)

    @property
    def _catalog(self) -> Catalog:
        return catalog_for(self._settings)

    @property
    def advisory_problems(self) -> int:
        """Advisory records that could not be read."""
        return len(self._catalog.problems)

    # Projects (TRM-07) --------------------------------------------------------------------------
    def save(
        self, manifest: Manifest, *, name: str, filename: str, owner: str | None, now: datetime
    ) -> Imported:
        """Store a list that was sent in, and say what is wrong with it. The caller commits."""
        project, replaced = store_manifest(
            self._session, manifest, name=name, filename=filename, owner=owner, now=now
        )
        found = [_finding(project, p, m) for p, m in match_all(manifest.packages, self._catalog)]
        view = _view(project, _counts(manifest.packages), found)
        return Imported(view, replaced, manifest.problems)

    def projects(self) -> ProjectList:
        by_project: dict[str, list[FindingView]] = defaultdict(list)
        projects = self._repository.projects()
        for finding in self._findings(projects):
            by_project[finding.project_id].append(finding)
        counts = self._repository.counts()
        none: tuple[int, int, int, set[str]] = (0, 0, 0, set())
        items = [_view(p, counts.get(p.id, none), by_project.get(p.id, [])) for p in projects]
        items.sort(
            key=lambda p: (
                SEVERITIES.index(p.worst_severity) if p.worst_severity else len(SEVERITIES),
                p.name.casefold(),
                p.id,
            )
        )
        return ProjectList(
            items, sum(p.packages for p in items), len(by_project), self.advisory_problems
        )

    def project(self, project_id: str) -> tuple[ProjectView, list[Package], list[FindingView]]:
        project = _existing(self._repository, project_id)
        packages = self._repository.packages_of(project_id)
        findings = sorted(
            (_finding(project, p, m) for p, m in match_all(packages, self._catalog)), key=_order
        )
        return _view(project, _counts(packages), findings), packages, findings

    # Findings (TRM-08) --------------------------------------------------------------------------
    def _findings(self, projects: Sequence[SupplyProjectRecord]) -> list[FindingView]:
        catalog = self._catalog
        by_id = {p.id: p for p in projects}
        rows = self._repository.named(catalog.by_package)
        found = [
            _finding(by_id[project_id], package, match)
            for project_id, package in rows
            if project_id in by_id
            for _, match in match_all([package], catalog)
        ]
        return sorted(found, key=_order)

    def findings(
        self, *, severity: Severity | None, q: str | None
    ) -> tuple[list[FindingView], dict[str, int]]:
        """Findings at this severity or worse that match the search, and how many there are of
        each severity among everything that matches the search."""
        needle = (q or "").strip().casefold()
        found = [
            f
            for f in self._findings(self._repository.projects())
            if not needle
            or any(
                needle in text.casefold()
                for text in (f.package.name, f.project, f.advisory_id, *f.aliases)
            )
        ]
        counts = Counter(f.severity for f in found)
        if severity is not None:
            worst = SEVERITIES[: SEVERITIES.index(severity) + 1]
            found = [f for f in found if f.severity in worst]
        return found, {s: counts.get(s, 0) for s in SEVERITIES}

    # Are we affected? (TRM-06) ------------------------------------------------------------------
    def affected(
        self,
        *,
        package: str | None,
        version: str | None,
        ecosystem: Ecosystem | None,
        advisory: str | None,
    ) -> Affected:
        if (package is None) == (advisory is None):
            raise InvalidRequestError("Give either a package or an advisory, not both and not none")
        if package is not None:
            return self._by_package(
                _text(package, "package"), _text(version, "version") if version else None, ecosystem
            )
        if version is not None or ecosystem is not None:
            raise InvalidRequestError("A version or an ecosystem goes with a package")
        return self._by_advisory(_text(advisory or "", "advisory"))

    def _by_advisory(self, name: str) -> Affected:
        catalog = self._catalog
        known = catalog.named(name)
        unread = [p for p in catalog.problems if p.may_be_called(name)]
        if not known:
            hint = f" {_unread(len(unread), 'may be it')}" if unread else ""
            return Affected(
                False,
                f"Unknown: no advisory called {name} is loaded here, so nothing was checked "
                f"against it. Search for the package by name instead, or add the advisory.{hint}",
                0,
                "unknown",
                0,
                len(catalog.problems),
            )
        names = {(a.ecosystem, a.package) for a in known}
        uses = []
        for project_id, found in self._repository.named(names):
            matches = match_package(found, catalog.for_package(found.ecosystem, found.name))
            asked = [m for m in matches if m.advisory in known]
            uses.append(
                _Use(project_id, found, matches, bool(asked), any(m.certain for m in asked))
            )
        packages = sorted({a.package for a in known})
        absent = (
            f"{packages[0]} was not found"
            if len(packages) == 1
            else f"none of the {len(packages):,} packages in {name} was found"
        )
        used = in_words(sorted({u.package.name for u in uses}) or packages, 3)
        what = f"a version affected by {name}"
        asked_for = _Question(used, absent, names, what, len(unread), by_advisory=True)
        return self._answer(uses, asked_for, known)

    def _by_package(self, name: str, version: str | None, ecosystem: Ecosystem | None) -> Affected:
        asked: list[Ecosystem] = [ecosystem] if ecosystem else ["pypi", "npm"]
        names = {(e, canonical(e, name)) for e in asked if valid_name(e, name)}
        if not names:
            raise InvalidRequestError(
                "Give only the name of the package, without a version or extras: "
                f"{clean(name, 80)} is not a package name"
            )
        catalog = self._catalog
        rows = [row for pair in sorted(names) for row in self._repository.named_in_any_case(*pair)]
        known = [a for pair in sorted(names) for a in catalog.about(*pair)]
        if version is not None:
            _check_version(version, [e for e, _ in names], rows, known)
            known = [a for a in known if match_version(a, version)]
        uses = []
        for project_id, found in rows:
            matches = match_package(found, catalog.for_package(found.ecosystem, found.name))
            if version is None:
                hit, certain = True, not matches or any(m.certain for m in matches)
            elif found.version is not None:
                hit = certain = same_version(found.ecosystem, found.version, version)
            else:
                hit, certain = _may_be(found, version), False
            uses.append(_Use(project_id, found, matches, hit, certain))
        unread = sum(p.may_be_about(names) for p in catalog.problems)
        what = name if version is None else f"{name} {version}"
        asked_for = _Question(name, f"{name} was not found", names, what, unread, version)
        return self._answer(uses, asked_for, known)

    def _items(
        self, uses: Sequence["_Use"], projects: dict[str, SupplyProjectRecord]
    ) -> list[AffectedPackageView]:
        names = {o.id: o.name for o, _ in OrganizationRepository(self._session).list_with_counts()}
        items = [
            AffectedPackageView(
                use.project_id,
                projects[use.project_id].name,
                projects[use.project_id].organization_id,
                names.get(projects[use.project_id].organization_id, ""),
                projects[use.project_id].owner,
                use.certain,
                tuple(m.advisory.id for m in use.matches),
                use.package,
            )
            for use in uses
        ]
        items.sort(  # what has a known problem first, and what is certain before what may be
            key=lambda i: (
                not i.advisory_ids, not i.certain, i.project.casefold(), i.project_id,
                i.package.depth, i.package.name, i.package.version or "", i.package.requirement,
            )
        )  # fmt: skip
        return items

    def _answer(
        self, uses: Sequence["_Use"], asked: "_Question", advisories: Sequence[Advisory]
    ) -> Affected:
        projects = {p.id: p for p in self._repository.projects()}
        ecosystems = {e for e, _ in asked.names}
        checked = [p for p in projects.values() if ecosystems & set(_HOLDS[p.kind])]
        gaps = [p for p in checked if not _complete(p)]
        uses = [u for u in uses if u.project_id in projects]
        hits = [u for u in uses if u.hit]
        views = [
            AdvisoryView(
                a.id, a.aliases, a.ecosystem, a.package, a.kind, a.severity, a.title,
                describe_affected(a), fixed_in(a),
            )
            for a in advisories
        ]  # fmt: skip
        verdict, message = _judge(uses, asked)
        if verdict == "clear" and not checked:
            verdict = "unknown"
            message = "This could not be checked: " + (
                "no dependency list of this kind has been sent in."
                if projects
                else "no dependency list has been sent in yet."
            )
        elif verdict == "clear":
            where = _count(len(checked), "application")
            if gaps or (asked.by_advisory and asked.unread):
                verdict = "unknown"
                message = f"Unknown: {asked.absent} in the {where} checked"
                message += ", but that is not certain." if gaps else "."
            else:
                message = f"No: {asked.absent} in the {where} checked."
        if checked and gaps:
            message += " " + _gaps(gaps, asked)
        if asked.unread and (asked.by_advisory or uses):
            message += " " + _unread(asked.unread, "may change this answer")
        return Affected(
            bool(hits),
            message,
            len(checked),
            verdict,
            len(gaps),
            len(self._catalog.problems),
            views,
            self._items(hits, projects),
        )


# What an answer is made from --------------------------------------------------------------------
@dataclass(frozen=True)
class _Use:
    """A package with the right name in some application, and what is known to be wrong with it."""

    project_id: str
    package: Package
    matches: list[Match]
    hit: bool  # it is, or may be, what was asked about
    certain: bool


@dataclass(frozen=True)
class _Question:
    package: str  # as it was typed, or as the advisory names it
    absent: str  # what to say when it is nowhere
    names: set[tuple[Ecosystem, str]]
    what: str
    unread: int  # advisory records that could not be read and may be about this
    version: str | None = None
    by_advisory: bool = False


def _applications(uses: Iterable[_Use]) -> set[str]:
    return {u.project_id for u in uses}


def _not_exact(uses: Iterable[_Use]) -> str:
    why = "the version is not pinned"
    if any(u.package.pinned for u in uses):
        why += " or cannot be compared"
    return why


def _judge(uses: Sequence[_Use], asked: _Question) -> tuple[Verdict, str]:
    """The verdict for what was found, and the message. `clear` when nothing was: the caller knows
    whether everything could be checked."""
    hits = [u for u in uses if u.hit]
    if asked.by_advisory:
        bad, maybe = [u for u in hits if u.certain], [u for u in hits if not u.certain]
    elif asked.version is not None:
        return _judge_version(uses, asked)
    else:
        bad = [u for u in hits if any(m.certain for m in u.matches)]
        maybe = [u for u in hits if u.matches and u not in bad]
    sure, may = _applications(bad), _applications(maybe) - _applications(bad)
    total = len(_applications(uses))
    use = f"{_count(total, 'application')} {'uses' if total == 1 else 'use'} {asked.package}"
    a_bad_one = asked.what if asked.by_advisory else "a version with a known problem"
    if sure:
        share = f", {len(sure):,} of them" if total > len(sure) else ""
        message = f"Yes: {use}{share} in {a_bad_one}."
        if may:
            message += f" {len(may):,} more may end up on one: {_not_exact(maybe)}."
        return "affected", message
    if may:
        who = "it" if total == 1 else "they" if total == len(may) else f"{len(may):,} of them"
        return "maybe", f"Maybe: {use}, and {who} may end up on {a_bad_one}: {_not_exact(maybe)}."
    if uses:
        none = "not in " + asked.what if asked.by_advisory else "with no known problem"
        return "in_use", f"In use: {use}, {none}."
    return "clear", ""


def _judge_version(uses: Sequence[_Use], asked: _Question) -> tuple[Verdict, str]:
    """One exact version was asked for. What is wrong with that one version counts."""
    hits = [u for u in uses if u.hit]
    sure = [u for u in hits if u.certain]
    may = _applications(u for u in hits if not u.certain) - _applications(sure)
    unsure = _not_exact(u for u in hits if not u.certain)
    problem = any(m.certain for u in sure for m in u.matches)
    if sure:
        n = len(_applications(sure))
        message = f"Yes: {_count(n, 'application')} {'uses' if n == 1 else 'use'} {asked.what}, "
        message += "a version with a known problem." if problem else "with no known problem."
        if may:
            message += f" {len(may):,} more may: {unsure}."
        if problem:
            return "affected", message
        return ("maybe" if any(u.matches for u in hits) else "in_use"), message
    if may:
        message = f"Maybe: {_count(len(may), 'application')} may end up on {asked.what}: {unsure}."
        return ("maybe" if any(u.matches for u in hits) else "in_use"), message
    if uses:
        others = len(_applications(uses))
        bad = any(m.certain for u in uses for m in u.matches)
        verb = "uses" if others == 1 else "use"
        return "in_use", (
            f"Not in this version: {asked.what} was not found, but "
            f"{_count(others, 'application')} {verb} another version, with "
            f"{'a' if bad else 'no'} known problem."
        )
    return "clear", ""


def _complete(project: SupplyProjectRecord) -> bool:
    return project.kind not in DIRECT_ONLY and not project.problem_count


def _incomplete_reason(project: SupplyProjectRecord) -> str | None:
    if _complete(project):
        return None
    left, reasons = project.problem_count, []
    if project.kind in DIRECT_ONLY:
        reasons.append("It lists direct dependencies only, so what those pull in is not known.")
        if left:
            reasons.append(
                f"{_count(left, 'line')} {'was' if left == 1 else 'were'} left out or could not "
                "be read in full."
            )
    else:
        what = "1 part of it" if left == 1 else f"{left:,} parts of it"
        reasons.append(f"{what} could not be checked.")
        if project.problems:
            first = str(project.problems[0]["message"])
            reasons.append(("" if left == 1 else "The first: ") + first + ".")
    return " ".join(reasons)


def _pointed_at(project: SupplyProjectRecord, names: set[tuple[Ecosystem, str]]) -> str | None:
    """The line that was left out and names a package asked about: the likeliest place for it."""
    wanted = {pip_name(name): name for _, name in names}
    for problem in project.problems:
        name, colon, _ = str(problem["message"]).partition(": ")
        if colon and (asked := wanted.get(pip_name(name))):
            line = problem["line"]
            where = f"line {line}, which is about {asked}," if line else f"a part about {asked}"
            return f"{where} could not be checked"
    return None


def _gaps(projects: Sequence[SupplyProjectRecord], asked: _Question) -> str:
    """Which applications could not be checked in full, and why."""
    described = []
    for project in projects:
        named = _pointed_at(project, asked.names)
        reasons = ["lists direct dependencies only"] if project.kind in DIRECT_ONLY else []
        if named:
            reasons.append(named)
        elif not reasons:
            parts = _count(project.problem_count, "part")
            reasons.append(f"{parts} of the list could not be checked")
        described.append((not named, project.name.casefold(), project.name, ", and ".join(reasons)))
    described.sort()
    shown = "; ".join(f"{name} ({why})" for _, _, name, why in described[:_SHOWN_GAPS])
    if len(described) > _SHOWN_GAPS:
        shown += f"; and {len(described) - _SHOWN_GAPS:,} more"
    return f"{_count(len(projects), 'application')} could not be checked in full: {shown}."


def _unread(number: int, may: str) -> str:
    return f"{_count(number, 'advisory record')} could not be read and {may}."


def _check_version(
    version: str,
    ecosystems: Sequence[Ecosystem],
    rows: Sequence[tuple[str, Package]],
    known: Sequence[Advisory],
) -> None:
    """Only one exact version can be compared. A range would quietly find nothing."""
    if any(p.version and same_version(p.ecosystem, p.version, version) for _, p in rows):
        return  # an old version such as 2004d: nobody can sort it, but it is the same text
    concerned = {p.ecosystem for _, p in rows} | {a.ecosystem for a in known}
    fits = [is_exact(e, version) for e in concerned or ecosystems]
    if not (all(fits) if concerned else any(fits)):
        example = "4.17.21" if (concerned or set(ecosystems)) == {"npm"} else "2.31.0"
        raise InvalidRequestError(
            f"{clean(version, 64)} is not one exact version, so it cannot be compared. Give one "
            f"exact version, such as {example}, or leave it out to see every use"
        )


def _may_be(package: Package, version: str) -> bool:
    """Could this requirement end up as that version? When it cannot be told: yes, maybe."""
    key = version_key(package.ecosystem, without_local(package.ecosystem, version))
    allowed = allowed_versions(package.ecosystem, package.requirement)
    return key is None or any(contains(span, key) for span in allowed)


def tidy_names(name: str, filename: str, owner: str | None) -> tuple[str, str, str | None]:
    """Check what came with the file. Browsers may put a folder before the file name."""
    plain = filename.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if owner is not None and owner.strip():
        owner = _text(owner, "owner")
    return _text(name, "application name"), _text(plain, "file name"), owner
