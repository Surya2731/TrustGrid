"""Temporary access ends by itself: at start and in every round, also when nothing is collected on a
schedule, and without waiting for a collector that is slow (IDN-14)."""

import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from access_helpers import account, asked, change, grants
from helpers import make_app
from incident_helpers import sign_in
from trustgrid.collect.engine import Repeat
from trustgrid.db.models import ElevationRecord, RoleGrantRecord
from trustgrid.schemas.user import Role


def test_idn_14_a_repeat_works_at_start_and_goes_on_after_a_failure() -> None:
    calls: list[str] = []
    twice = threading.Event()

    def fails() -> int:
        calls.append("a")
        raise RuntimeError("the database is busy")  # must not stop the rest

    def works() -> int:
        calls.append("b")
        if calls.count("b") >= 2:
            twice.set()
        return 0

    repeat = Repeat("test", 0.01, [("a_failed", fails), ("b_failed", works)])
    repeat.start()
    assert twice.wait(5)
    repeat.stop()
    assert calls[:4] == ["a", "b", "a", "b"]


@pytest.mark.parametrize("scheduler", [False, True])
def test_idn_14_access_ends_whether_or_not_collectors_run_on_a_schedule(
    tmp_path: Path, scheduler: bool
) -> None:
    url = f"sqlite:///{tmp_path}/t.db"
    app = make_app(db_url=url, data_dir=tmp_path, collect_poll_seconds=5)
    app.state.settings.collect_scheduler = scheduler
    first = TestClient(app)  # without the context manager, so nothing is started yet
    staff, admin = sign_in(first, app), sign_in(first, app, Role.ADMIN)
    ann = account(app)
    made = asked(first, staff, ann)
    assert first.post(f"/api/v1/elevations/{made['id']}/approve", headers=admin).is_success
    assert len(grants(app, ann)) == 1
    over = datetime.now(UTC) - timedelta(minutes=5)
    change(app, ElevationRecord, made["id"], expires_at=over)
    change(app, RoleGrantRecord, grants(app, ann)[0].id, expires_at=over)

    with TestClient(app):
        end = time.monotonic() + 8
        while grants(app, ann) and time.monotonic() < end:
            time.sleep(0.05)
    assert grants(app, ann) == []
