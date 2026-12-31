"""FND-04: signing in does not tell which addresses have an account, however often one tries."""

import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from freezegun import freeze_time
from sqlalchemy import func, select

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.auth import service as auth_service
from trustgrid.auth.service import AuthService
from trustgrid.core.errors import AccountLockedError, InvalidCredentialsError
from trustgrid.db import auth_repository
from trustgrid.db.models import AuditRecord, UnknownSignInRecord, UserRecord
from trustgrid.db.session import session_scope

LOGIN = "/api/v1/auth/login"
KNOWN, UNKNOWN = "real@example.com", "nobody@example.com"
WRONG = "not the right password"


@pytest.fixture
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth_service, "REFUSAL_SECONDS", 0.0)


def attempt(client: TestClient, email: str, password: str = WRONG, **more: Any) -> tuple[Any, ...]:
    """All there is to see, apart from what differs in every answer."""
    answer = client.post(LOGIN, json={"email": email, "password": password, **more})
    body = {k: v for k, v in answer.json().items() if k != "request_id"}
    kept = {
        k: v for k, v in answer.headers.items() if k not in ("x-request-id", "date", "traceparent")
    }
    kept["has-traceparent"] = str("traceparent" in answer.headers)
    wait = int(kept.pop("retry-after", 0))
    return answer.status_code, body, kept, wait


def same(one: tuple[Any, ...], other: tuple[Any, ...]) -> bool:
    return one[:3] == other[:3] and abs(one[3] - other[3]) <= 2  # a second may pass in between


def counted(app: FastAPI) -> list[UnknownSignInRecord]:
    with session_scope(app.state.session_factory) as session:
        return list(session.scalars(select(UnknownSignInRecord)))


@pytest.mark.usefixtures("quick")
def test_fnd_04_an_unknown_address_is_locked_like_a_known_one(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app, KNOWN)
    with freeze_time(datetime(2026, 5, 4, 9, 0, tzinfo=UTC)) as clock:
        seen = []
        for minutes in (0, 0, 1, 5, 0, 0, 2, 12, 2, 0, 0, 0, 0, 0, 20):
            clock.tick(timedelta(minutes=minutes))
            known, unknown = attempt(client, KNOWN), attempt(client, UNKNOWN)
            assert same(known, unknown), (known, unknown)
            seen.append(known[0])
    # five guesses, the lock for 15 minutes, five more, the lock again, and once more
    assert seen == [401] * 5 + [429] * 3 + [401] * 5 + [429] + [401]


@pytest.mark.usefixtures("quick")
def test_fnd_04_how_the_address_is_written_and_which_page_make_no_difference(
    client: TestClient, app: FastAPI
) -> None:
    add_user(app, KNOWN)
    ways = [str.upper, str.title, lambda e: f"  {e} ", str, str.upper, str.title]
    pages: list[dict[str, Any]] = [{}, {"portal": "customer"}, {"portal": "enterprise"}] * 2
    seen = []
    for way, page in zip(ways, pages, strict=True):
        known = attempt(client, way(KNOWN), **page)
        assert same(known, attempt(client, way(UNKNOWN), **page))
        seen.append(known[0])
    assert seen == [401] * 5 + [429]
    assert len(counted(app)) == 1


@pytest.mark.usefixtures("quick")
def test_fnd_04_the_lock_of_an_unknown_address_survives_a_restart(tmp_path: Path) -> None:
    def start() -> FastAPI:
        return make_app(db_url=f"sqlite:///{tmp_path}/t.db", data_dir=tmp_path)

    app = start()
    add_user(app, KNOWN)
    with TestClient(app) as client:
        for _ in range(3):
            assert same(attempt(client, KNOWN), attempt(client, UNKNOWN))
    with TestClient(start()) as client:
        for _ in range(2):
            assert same(attempt(client, KNOWN), attempt(client, UNKNOWN))
    with TestClient(start()) as client:
        known, unknown = attempt(client, KNOWN), attempt(client, UNKNOWN)
        assert same(known, unknown)
        assert known[0] == 429


def test_fnd_04_every_refused_sign_in_takes_the_same_time(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_user(app, KNOWN)
    waits: list[float] = []
    clock = iter([10.0, 10.1, 20.0, 20.02] * 6 + [30.0, 99.0])
    monkeypatch.setattr(auth_service.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(auth_service.time, "sleep", waits.append)
    with app.state.session_factory() as session:
        service = AuthService(session, app.state.settings)
        for _ in range(6):  # the sixth is the lock, which checks no password and would be faster
            for email in (KNOWN, UNKNOWN):
                with pytest.raises((InvalidCredentialsError, AccountLockedError)):
                    service.login(email, WRONG)
                assert not session.in_transaction()  # nothing is held while it waits
        with pytest.raises(AccountLockedError):
            service.login(UNKNOWN, WRONG)
    full = auth_service.REFUSAL_SECONDS
    assert waits == pytest.approx([full - 0.1, full - 0.02] * 6 + [0.0])


def test_fnd_04_a_real_refusal_waits(client: TestClient, app: FastAPI) -> None:
    import time

    add_user(app, KNOWN)
    for email in (KNOWN, UNKNOWN):
        began = time.monotonic()
        attempt(client, email)
        assert time.monotonic() - began >= auth_service.REFUSAL_SECONDS


@pytest.mark.usefixtures("quick")
def test_fnd_04_as_much_work_for_an_unknown_address(
    client: TestClient, app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    add_user(app, KNOWN)
    checks: list[str] = []
    real = auth_service.verify_password
    monkeypatch.setattr(
        auth_service, "verify_password", lambda stored, pw: checks.append(pw) or real(stored, pw)
    )
    for _ in range(7):
        attempt(client, KNOWN)
    of_known = len(checks)
    for _ in range(7):
        attempt(client, UNKNOWN)
    assert (of_known, len(checks) - of_known) == (5, 5)


@pytest.mark.usefixtures("quick")
def test_fnd_04_the_address_is_not_stored(client: TestClient, app: FastAPI) -> None:
    from trustgrid.auth.service import _sha256

    attempt(client, UNKNOWN)
    [row] = counted(app)
    everything = str([getattr(row, c.name) for c in UnknownSignInRecord.__table__.columns])
    assert "nobody" not in everything
    assert "example" not in everything
    # nor something that a list of addresses would give away
    assert row.address_hash not in {_sha256(UNKNOWN), _sha256(f"sign-in:{UNKNOWN}")}
    with session_scope(app.state.session_factory) as session:
        about = session.scalar(
            select(func.count()).where(AuditRecord.action == "auth.failed_attempt")
        )
    assert about == 0  # the audit log cannot be trimmed, so a stranger must not fill it


@pytest.mark.usefixtures("quick")
def test_fnd_04_a_stranger_cannot_fill_the_database(
    client: TestClient, app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(auth_repository, "MAX_UNKNOWN", 5)
    monkeypatch.setattr(auth_service, "verify_password", lambda *_: False)
    for _ in range(6):
        attempt(client, UNKNOWN)
    for number in range(4):
        attempt(client, f"n{number}@example.com")
    assert attempt(client, UNKNOWN)[0] == 429  # looked at again, so it is among the newest
    for number in range(4, 8):
        attempt(client, f"n{number}@example.com")
        assert len(counted(app)) == 5
    assert attempt(client, UNKNOWN)[0] == 429
    for number in range(8, 13):
        attempt(client, f"n{number}@example.com")
    assert len(counted(app)) == 5
    assert attempt(client, UNKNOWN)[0] == 401  # it was the oldest


@pytest.mark.usefixtures("quick")
def test_fnd_04_nobody_who_exists_is_locked_by_it(client: TestClient, app: FastAPI) -> None:
    for _ in range(6):
        attempt(client, UNKNOWN)
    assert attempt(client, UNKNOWN)[0] == 429
    add_user(app, UNKNOWN)  # the account is made while its address is locked
    assert attempt(client, UNKNOWN, GOOD_PASSWORD)[0] == 200
    for _ in range(4):
        assert attempt(client, UNKNOWN)[0] == 401  # a full allowance of its own
    assert attempt(client, UNKNOWN, GOOD_PASSWORD)[0] == 200
    add_user(app, KNOWN)
    for _ in range(5):
        attempt(client, "reall@example.com")
    assert attempt(client, KNOWN, GOOD_PASSWORD)[0] == 200
    with session_scope(app.state.session_factory) as session:
        assert set(session.scalars(select(UserRecord.failed_attempts))) == {0}


@pytest.fixture
def on_disk(tmp_path: Path) -> Iterator[FastAPI]:
    app = make_app(db_url=f"sqlite:///{tmp_path}/t.db", data_dir=tmp_path)
    yield app
    app.state.engine.dispose()


@pytest.mark.usefixtures("quick")
def test_fnd_04_parallel_guesses_at_an_unknown_address_stop_at_the_limit(
    on_disk: FastAPI,
) -> None:
    ready = threading.Barrier(12)
    outcomes: list[str] = []

    def guess() -> None:
        with on_disk.state.session_factory() as session:
            service = AuthService(session, on_disk.state.settings)
            ready.wait()
            try:
                service.login(UNKNOWN, WRONG)
            except Exception as error:  # noqa: BLE001 - counted below
                outcomes.append(type(error).__name__)

    threads = [threading.Thread(target=guess) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert sorted(outcomes) == ["AccountLockedError"] * 7 + ["InvalidCredentialsError"] * 5
    assert len(counted(on_disk)) == 1
