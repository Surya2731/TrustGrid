"""The list of dependencies to look at, for every application a session may see (TRM-09)."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.db.reference_repository import ReferenceRepository
from trustgrid.db.supply_repository import SupplyRepository
from trustgrid.detect.lists import Listed, ReferenceLists
from trustgrid.supply.changes import Change, ChangeKind
from trustgrid.supply.lookalike import lookalike_of
from trustgrid.supply.model import Package
from trustgrid.supply.review import (
    CODES,
    Codes,
    Flag,
    codes_of,
    flags_of,
    is_public_registry,
    rank,
)

_REGISTRIES = "approved_registries"
_NAMES = 500  # in one statement
News = dict[tuple[str, str, str, str | None], ChangeKind]


@dataclass(frozen=True)
class ReviewItem:
    project_id: str
    organization_id: str
    project: str
    ecosystem: str
    package: str
    version: str | None
    previous_version: str | None
    direct: bool
    path: tuple[str, ...]
    first_seen: datetime
    flags: tuple[Flag, ...]


def _unknown_hosts(
    session: Session, hosts: list[tuple[str, str]], now: datetime
) -> set[tuple[str, str]]:
    """The (organization, host) pairs that organization did not approve."""
    own: dict[str, list[Listed]] = defaultdict(list)
    for entry in ReferenceRepository(session).entries(_REGISTRIES):
        own[entry.organization_id].append(entry)  # one organization never approves for another
    lists = {o: ReferenceLists({_REGISTRIES: own.get(o, [])}) for o, _ in hosts}
    return {
        (organization, host)
        for organization, host in hosts
        if not is_public_registry(host)
        and not lists[organization].has(_REGISTRIES, [host], scope=None, at=now)
    }


def review(
    session: Session,
    *,
    code: str | None,
    project_id: str | None,
    now: datetime,
    offset: int = 0,
    limit: int | None = None,
) -> tuple[list[ReviewItem], int, dict[str, int]]:
    """Packages with at least one flag, most serious first: one page of them, how many there are,
    and how many have each flag. Only what decides the order is read for all of them; the packages
    themselves and the texts only for the page, because a big update brings tens of thousands."""
    if code is not None and code not in CODES:
        raise InvalidRequestError(f"code must be one of: {', '.join(sorted(CODES))}")
    repository = SupplyRepository(session)
    if project_id is not None and repository.get(project_id) is None:
        raise NotFoundError("Project not found")
    projects = {p.id: p for p in repository.projects() if project_id in (None, p.id)}
    titles = {p.id: p.name.casefold() for p in projects.values()}
    names, hosts = repository.names_and_hosts(project_id)
    alike = {(e, n) for e, n in names if lookalike_of(e, n)}
    unknown = _unknown_hosts(session, hosts, now)
    news = repository.news(project_id)

    counted: Counter[Codes] = Counter()
    order: list[tuple[tuple[Any, ...], str, Codes]] = []
    for row in repository.to_review(
        alike, {h for _, h in unknown}, {key[0] for key in news}, project_id
    ):
        id_, owner, ecosystem, name, version, script, pinned, host, own = row
        project = projects.get(owner)
        change = news.get((owner, ecosystem, name, version))
        if project is None:
            continue
        codes = codes_of(
            own=own,
            lookalike=(ecosystem, name) in alike,
            known_host=host is None or (project.organization_id, host) not in unknown,
            install_script=script,
            pinned=pinned,
            change=change,
        )
        if not codes:
            continue
        counted[codes] += 1
        if code is None or any(c == code for c, _ in codes):
            order.append(
                ((*rank(codes), titles[owner], owner, name, version or "", id_), id_, codes)
            )
    order.sort(key=lambda entry: entry[0])
    by_code: Counter[str] = Counter()
    for codes, number in counted.items():
        for flag, _ in codes:
            by_code[flag] += number

    page = order[offset : None if limit is None else offset + limit]
    packages = repository.by_ids([id_ for _, id_, _ in page])
    history = _History(repository, packages.values(), news)
    items = []
    for _, id_, codes in page:
        if id_ not in packages:
            continue  # a new list has just taken the place of this one
        owner, package = packages[id_]
        project = projects[owner]
        brought = history.brought(owner, package)
        items.append(
            ReviewItem(
                project_id=owner,
                organization_id=project.organization_id,
                project=project.name,
                ecosystem=package.ecosystem,
                package=package.name,
                version=package.version,
                previous_version=brought.from_version if brought else None,
                direct=package.direct,
                path=package.path,
                first_seen=history.first_seen.get(
                    (owner, package.ecosystem, package.name), project.created_at
                ),
                flags=flags_of(package, brought, codes),
            )
        )
    return items, len(order), {c: by_code[c] for c in CODES if by_code[c]}


class _History:
    """What is remembered about the packages of one page (at most a few hundred)."""

    def __init__(
        self, repository: SupplyRepository, page: Iterable[tuple[str, Package]], news: News
    ) -> None:
        packages = list(page)
        self._news = news
        self.first_seen: dict[tuple[str, str, str], datetime] = {}
        self._from: dict[tuple[str, str, str, str | None], tuple[datetime, str | None]] = {}
        names = sorted({p.name for _, p in packages})
        for start in range(0, len(names), _NAMES):
            rows = repository.changes_of({o for o, _ in packages}, names[start : start + _NAMES])
            for r in rows:
                package = (r.project_id, r.ecosystem, r.name)
                if r.kind == "new":
                    self.first_seen[package] = min(self.first_seen.get(package, r.at), r.at)
                key = (*package, r.to_version)
                if key not in self._from or self._from[key][0] < r.at:
                    self._from[key] = (r.at, r.from_version)

    def brought(self, project_id: str, package: Package) -> Change | None:
        key = (project_id, package.ecosystem, package.name, package.version)
        kind = self._news.get(key)
        if kind is None:
            return None
        _, before = self._from.get(key, (None, None))
        return Change(package.ecosystem, package.name, kind, before, package.version)
