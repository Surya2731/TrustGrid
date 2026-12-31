"""TRM-06 and TRM-08 stay quick: 200 applications with 1,000 packages each (200,000 rows).

Findings are worked out on every read, so this is what each opening of the screen costs. Timed in
CPU seconds (`process_time`) and the best of three runs counts, so a busy machine does not fail
quick code. Measured on the development machine: 0.3 s for the project list, 0.1 s for findings
and under 0.05 s for "do we use this package?"."""

import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import insert

from helpers import make_app
from trustgrid.db.models import SupplyPackageRecord, SupplyProjectRecord
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.supply.service import SupplyService

PROJECTS, PACKAGES = 200, 1_000
MAXIMUM = 1.5  # seconds
FLAWED = ("lodash", "minimist", "qs", "semver", "ws", "json5", "braces", "axios")


def _rows(project: int) -> list[dict[str, Any]]:
    names = [*FLAWED, *(f"package-{project % 7}-{n}" for n in range(PACKAGES - len(FLAWED)))]
    return [
        {
            "id": f"{project}-{n}",
            "organization_id": DEFAULT_ORGANIZATION_ID,
            "project_id": f"p{project}",
            "ecosystem": "npm",
            "name": name,
            "version": "1.0.0" if n % 3 else None,
            "requirement": "^1.0.0",
            "pinned": bool(n % 3),
            "direct": n < 40,
            "dev": False,
            "depth": 1 + n % 6,
            "path": [f"package-{d}" for d in range(n % 6)] + [name],
        }
        for n, name in enumerate(names)
    ]


def _best(work: Callable[[], object]) -> float:
    times = []
    for _ in range(3):
        started = time.process_time()
        work()
        times.append(time.process_time() - started)
    return min(times)


def test_trm_08_findings_for_200_projects_of_1000_packages(tmp_path: Path) -> None:
    app = make_app(advisories_dir=tmp_path)
    now = datetime.now(UTC)
    with app.state.session_factory() as session:
        for number in range(PROJECTS):
            session.add(
                SupplyProjectRecord(
                    id=f"p{number}",
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    name=f"App {number}",
                    manifest="package-lock.json",
                    kind="package_lock",
                    owner=None,
                    synthetic=True,
                    problems=[
                        {"line": None, "message": f"left-out-{n}: not read"} for n in range(100)
                    ],
                    problem_count=100,
                    created_at=now,
                    updated_at=now,
                )
            )
        session.flush()
        for number in range(PROJECTS):
            session.execute(insert(SupplyPackageRecord.__table__), _rows(number))
        session.commit()

        service = SupplyService(session, app.state.settings)
        listed = service.projects()
        found, _ = service.findings(severity=None, q=None)
        assert listed.packages == PROJECTS * PACKAGES
        assert listed.affected_projects == PROJECTS
        assert len(found) >= PROJECTS

        def by_package() -> object:
            return service.affected(package="qs", version="1.0.0", ecosystem=None, advisory=None)

        assert _best(service.projects) < MAXIMUM
        assert _best(lambda: service.findings(severity=None, q=None)) < MAXIMUM
        assert _best(by_package) < MAXIMUM / 3
