"""Persistence for applications, the packages they use (TRM-07) and what changed in them (TRM-09).
It never commits.

A row with depth 0 is the application itself, stored only when it runs a script on install. It is
not one of the application's packages, so everything but the review leaves it out."""

from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Sequence
from datetime import datetime
from typing import Any, cast
from uuid import uuid4

from sqlalchemy import ColumnElement, and_, case, delete, exists, func, insert, or_, select
from sqlalchemy.orm import Session

from trustgrid.db.models import SupplyChangeRecord as Changed
from trustgrid.db.models import SupplyPackageRecord as P
from trustgrid.db.models import SupplyProjectRecord as Project
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.supply.changes import Change, ChangeKind
from trustgrid.supply.model import Package, Problem

_CHUNK = 500  # names in one query; SQLite limits how many values a statement may hold
_MANY = 4 * _CHUNK  # from here on, reading all packages once is faster than asking by name
_COLUMNS = (
    P.project_id, P.ecosystem, P.name, P.version, P.requirement, P.pinned, P.direct, P.dev,
    P.depth, P.path, P.install_script, P.package_host,
)  # fmt: skip


def _package(row: Any) -> tuple[str, Package]:
    return row.project_id, Package(
        row.ecosystem, row.name, row.version, row.requirement, row.pinned, row.direct, row.dev,
        row.depth, tuple(row.path), row.install_script, row.package_host,
    )  # fmt: skip


def _parts(values: Collection[str]) -> Iterator[list[str]]:
    every = sorted(values)
    return (every[n : n + _CHUNK] for n in range(0, len(every), _CHUNK))


def _with_names(names: Collection[tuple[str, str]]) -> list[ColumnElement[bool]]:
    """What to ask for to find packages with these names, a statement each. Limited to one
    organization, SQLite may read all its packages for every statement, so many names are not
    asked for in parts: everything is read once, and the caller leaves out what it did not want."""
    by_ecosystem: dict[str, list[str]] = defaultdict(list)
    for ecosystem, name in names:
        by_ecosystem[ecosystem].append(name)
    if len(names) > _MANY:
        return [P.ecosystem.in_(sorted(by_ecosystem))]
    return [
        and_(P.ecosystem == ecosystem, P.name.in_(some))
        for ecosystem, found in sorted(by_ecosystem.items())
        for some in _parts(found)
    ]


class SupplyRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def projects(self) -> list[Project]:
        return list(self._session.execute(select(Project).order_by(Project.name)).scalars())

    def get(self, project_id: str) -> Project | None:
        return self._session.execute(
            select(Project).where(Project.id == project_id)
        ).scalar_one_or_none()

    def counts(self) -> dict[str, tuple[int, int, int, set[str]]]:
        """Packages, direct ones, not pinned ones and ecosystems of every project."""
        rows = self._session.execute(
            select(
                P.project_id,
                func.count(),
                func.sum(case((P.direct.is_(True), 1), else_=0)),
                func.sum(case((P.pinned.is_(True), 0), else_=1)),
                func.min(P.ecosystem),
                func.max(P.ecosystem),
            )
            .where(P.depth > 0)
            .group_by(P.project_id)
        )
        return {r[0]: (r[1], int(r[2]), int(r[3]), {r[4], r[5]}) for r in rows}

    def packages_of(self, project_id: str) -> list[Package]:
        rows = self._session.execute(
            select(*_COLUMNS)
            .where(P.project_id == project_id, P.depth > 0)
            .order_by(P.depth, P.name, P.version)
        )
        return [_package(row)[1] for row in rows]

    def named(self, names: Iterable[tuple[str, str]]) -> list[tuple[str, Package]]:
        """(project id, package) for every use of these (ecosystem, name) pairs."""
        wanted = set(names)
        return [
            _package(row)
            for condition in _with_names(wanted)
            for row in self._session.execute(select(*_COLUMNS).where(condition, P.depth > 0))
            if (row.ecosystem, row.name) in wanted
        ]

    def named_in_any_case(self, ecosystem: str, name: str) -> list[tuple[str, Package]]:
        """Every use of one name, however its capitals are written."""
        rows = self._session.execute(
            select(*_COLUMNS).where(
                P.ecosystem == ecosystem, func.lower(P.name) == name.lower(), P.depth > 0
            )
        )
        return [_package(row) for row in rows]

    def named_here(self, name: str) -> Project | None:
        """The project of this name in the organization an import goes to."""
        return self._session.execute(
            select(Project).where(
                Project.organization_id == organization_for_insert(self._session),
                Project.name == name,
            )
        ).scalar_one_or_none()

    # What the review looks at (TRM-09) ----------------------------------------------------------
    def names_and_hosts(
        self, project_id: str | None
    ) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
        """Every (ecosystem, name) in use, and every (organization, host) packages come from."""
        mine = [P.depth > 0, *([P.project_id == project_id] if project_id else [])]
        names = self._session.execute(select(P.ecosystem, P.name).where(*mine).distinct())
        hosts = self._session.execute(
            select(P.organization_id, P.package_host)
            .where(P.package_host.is_not(None), *mine)
            .distinct()
        )
        return [(e, n) for e, n in names], [(o, h) for o, h in hosts if h]

    def to_review(
        self,
        names: Collection[tuple[str, str]],
        hosts: Collection[str],
        projects: Collection[str],
        project_id: str | None,
    ) -> Iterator[Any]:
        """(id, project, ecosystem, name, version, script, pinned, host, is the application) of the
        packages with an install script, without a pinned version, with one of these names, from
        one of these hosts or in one of these applications. The rest is not read, and of these
        only what decides their place in the list: there can be a great many."""
        mine = [P.project_id == project_id] if project_id else []
        own = P.depth == 0
        columns = (P.id, P.project_id, P.ecosystem, P.name, P.version, P.install_script, P.pinned,
                   P.package_host, own)  # fmt: skip
        wanted = set(names)
        others: list[ColumnElement[bool]] = [
            or_(P.install_script.is_(True), P.pinned.is_(False)),
            *(P.package_host.in_(some) for some in _parts(hosts)),
            *(P.project_id.in_(some) for some in _parts(projects)),
        ]
        seen: set[str] = set()
        for condition in others:
            for row in self._session.execute(select(*columns).where(condition, *mine)):
                if row[0] not in seen:
                    seen.add(row[0])
                    yield row
        for condition in _with_names(wanted):
            for row in self._session.execute(select(*columns).where(condition, *mine)):
                if row[0] not in seen and (row[2], row[3]) in wanted:
                    seen.add(row[0])
                    yield row

    def by_ids(self, ids: Collection[str]) -> dict[str, tuple[str, Package]]:
        found: dict[str, tuple[str, Package]] = {}
        for some in _parts(ids):
            for row in self._session.execute(select(P.id, *_COLUMNS).where(P.id.in_(some))):
                found[row.id] = _package(row)
        return found

    def news(self, project_id: str | None) -> dict[tuple[str, str, str, str | None], ChangeKind]:
        """(project, ecosystem, name, version) -> what the newest list of each application brought.
        What an older one brought is not news any more."""
        mine = [Changed.project_id == project_id] if project_id else []
        latest = (
            select(Changed.project_id, func.max(Changed.at).label("at"))
            .where(*mine)
            .group_by(Changed.project_id)
            .subquery()
        )
        rows = self._session.execute(
            select(
                Changed.project_id, Changed.ecosystem, Changed.name, Changed.to_version,
                Changed.kind,
            )
            .join(latest, latest.c.project_id == Changed.project_id)
            .where(Changed.at == latest.c.at, *mine)
        )  # fmt: skip
        return {(row[0], row[1], row[2], row[3]): cast(ChangeKind, row[4]) for row in rows}

    def changes_of(self, projects: Collection[str], names: Collection[str]) -> Sequence[Changed]:
        """Everything remembered about a few packages."""
        return self._session.scalars(
            select(Changed).where(Changed.project_id.in_(projects), Changed.name.in_(names))
        ).all()

    def save_changes(
        self, project: Project, changes: Collection[Change], now: datetime, *, baseline: bool
    ) -> None:
        """Remember what this list brought. When a package was first seen is kept for as long as
        it is in use; an older version change makes way for the newer ones. A list without any
        change leaves what the one before it brought."""
        earlier = Changed.project_id == project.id
        if baseline:
            self._session.execute(delete(Changed).where(earlier))
            return
        if changes:
            self._session.execute(delete(Changed).where(earlier, Changed.kind == "version_changed"))
        self._session.execute(  # packages that are no longer in the list
            delete(Changed).where(
                earlier,
                ~exists().where(
                    P.project_id == Changed.project_id,
                    P.ecosystem == Changed.ecosystem,
                    P.name == Changed.name,
                    P.depth > 0,
                ),
            ),
            execution_options={"synchronize_session": False},
        )
        if changes:
            self._session.execute(
                insert(Changed),
                [
                    {
                        "id": str(uuid4()),
                        "organization_id": project.organization_id,
                        "project_id": project.id,
                        "ecosystem": c.ecosystem,
                        "name": c.name,
                        "kind": c.kind,
                        "from_version": c.from_version,
                        "to_version": c.to_version,
                        "at": now,
                    }
                    for c in changes
                ],
            )

    def replace(
        self,
        *,
        name: str,
        manifest: str,
        kind: str,
        owner: str | None,
        keep_owner: bool,
        packages: Collection[Package],
        problems: Sequence[Problem],
        problem_count: int,
        synthetic: bool,
        now: datetime,
    ) -> tuple[Project, bool]:
        """Save a project's list, taking the place of an earlier one of the same name in the same
        organization. Returns the project and whether there was one. The caller commits."""
        organization = organization_for_insert(self._session)
        project = self.named_here(name)
        replaced = project is not None
        if project is None:
            project = Project(
                id=str(uuid4()), organization_id=organization, name=name, created_at=now
            )
            self._session.add(project)
        else:
            self._session.execute(delete(P).where(P.project_id == project.id))
        project.manifest, project.kind = manifest, kind
        if not (replaced and keep_owner):
            project.owner = owner
        project.problems = [{"line": p.line, "message": p.message} for p in problems]
        project.problem_count = problem_count
        project.synthetic, project.updated_at = synthetic, now
        self._session.flush()
        if packages:
            self._session.execute(
                insert(P),
                [
                    {
                        "id": str(uuid4()),
                        "organization_id": organization,
                        "project_id": project.id,
                        "ecosystem": p.ecosystem,
                        "name": p.name,
                        "version": p.version,
                        "requirement": p.requirement,
                        "pinned": p.pinned,
                        "direct": p.direct,
                        "dev": p.dev,
                        "depth": p.depth,
                        "path": list(p.path),
                        "install_script": p.install_script,
                        "package_host": p.package_host,
                    }
                    for p in packages
                ],
            )
        return project, replaced

    def delete(self, project_id: str) -> None:
        self._session.execute(delete(Changed).where(Changed.project_id == project_id))
        self._session.execute(delete(P).where(P.project_id == project_id))
        self._session.execute(delete(Project).where(Project.id == project_id))

    def purge(self, *, synthetic: bool, source: str | None) -> None:
        """Remove what belongs to a dataset that is being deleted (FND-11).

        The generated dataset takes its projects with it. A real dataset is named by the source
        its records came from (okta-prod, aws, ...). A project has no such source, only the name
        somebody gave it, and that could be the same word by chance; so purging a real source
        never removes a project. A real project is removed with DELETE /supply/projects/{id}."""
        if not synthetic:
            return
        mine = select(Project.id).where(Project.synthetic.is_(True))
        for table in (Changed, P):
            self._session.execute(
                delete(table).where(table.project_id.in_(mine)),
                execution_options={"synchronize_session": False},
            )
        self._session.execute(
            delete(Project).where(Project.synthetic.is_(True)),
            execution_options={"synchronize_session": False},
        )
