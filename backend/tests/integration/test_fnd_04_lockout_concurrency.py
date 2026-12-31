"""FND-04 (manual-test weakness W1): the lockout limit holds under parallel guessing.

Twelve parallel wrong passwords must cause at most `lockout_threshold` password checks, not twelve.
These tests use a real database file and real threads, because an in-memory database hides races.
"""

import threading
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import Engine, update
from sqlalchemy.orm import Session, sessionmaker

from helpers import GOOD_PASSWORD, make_settings
from trustgrid.auth import service as auth_service
from trustgrid.auth.service import AuthService
from trustgrid.core.config import Settings
from trustgrid.core.errors import AccountLockedError, InvalidCredentialsError
from trustgrid.db.base import Base
from trustgrid.db.models import UserRecord
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope
from trustgrid.schemas.user import Role

THREADS = 12
THRESHOLD = 5
EMAIL = "target@example.com"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return make_settings(db_url=f"sqlite:///{tmp_path}/race.db", lockout_threshold=THRESHOLD)


@pytest.fixture
def db(settings: Settings) -> Iterator[tuple[Engine, sessionmaker[Session]]]:
    engine = create_db_engine(settings.db_url)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        AuthService(session, settings).create_user(EMAIL, GOOD_PASSWORD, Role.ANALYST)
    yield engine, factory
    engine.dispose()


@pytest.fixture
def password_checks(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Count every password verification the login service performs."""
    seen: list[str] = []
    guard = threading.Lock()
    real = auth_service.verify_password

    def counting(stored_hash: str, password: str) -> bool:
        with guard:
            seen.append(password)
        return real(stored_hash, password)

    monkeypatch.setattr(auth_service, "verify_password", counting)
    return seen


def _burst(
    factory: sessionmaker[Session], settings: Settings, password: str
) -> list[BaseException | str]:
    """Fire THREADS logins at once and return what each one raised (or "ok")."""
    barrier = threading.Barrier(THREADS)
    outcomes: list[BaseException | str] = [""] * THREADS

    def attempt(index: int) -> None:
        with factory() as session:
            service = AuthService(session, settings)
            barrier.wait()
            try:
                service.login(EMAIL, password)
                outcomes[index] = "ok"
            except Exception as error:  # noqa: BLE001 - collected and asserted on below
                outcomes[index] = error

    workers = [threading.Thread(target=attempt, args=(i,)) for i in range(THREADS)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=120)
    return outcomes


def test_w1_parallel_wrong_passwords_stop_at_the_threshold(
    settings: Settings, db: tuple[Engine, sessionmaker[Session]], password_checks: list[str]
) -> None:
    _engine, factory = db
    outcomes = _burst(factory, settings, "definitely the wrong password")

    assert len(password_checks) == THRESHOLD  # the other seven guesses were never checked
    assert sum(isinstance(o, InvalidCredentialsError) for o in outcomes) == THRESHOLD
    assert sum(isinstance(o, AccountLockedError) for o in outcomes) == THREADS - THRESHOLD
    assert not [o for o in outcomes if isinstance(o, str)]


def test_w1_account_is_locked_after_the_burst(
    settings: Settings, db: tuple[Engine, sessionmaker[Session]], password_checks: list[str]
) -> None:
    _engine, factory = db
    _burst(factory, settings, "definitely the wrong password")
    with factory() as session, pytest.raises(AccountLockedError):
        AuthService(session, settings).login(EMAIL, GOOD_PASSWORD)  # even the right one is refused
    assert len(password_checks) == THRESHOLD


def test_w1_burst_right_after_a_lock_expires_is_still_limited(
    settings: Settings, db: tuple[Engine, sessionmaker[Session]], password_checks: list[str]
) -> None:
    _engine, factory = db
    with session_scope(factory) as session:
        session.execute(
            update(UserRecord).values(
                failed_attempts=THRESHOLD, locked_until=datetime.now(UTC) - timedelta(seconds=1)
            )
        )
    _burst(factory, settings, "definitely the wrong password")
    assert len(password_checks) == THRESHOLD


def test_w1_a_correct_password_inside_the_limit_still_logs_in(
    settings: Settings, db: tuple[Engine, sessionmaker[Session]]
) -> None:
    _engine, factory = db
    for _ in range(THRESHOLD - 1):
        with factory() as session, pytest.raises(InvalidCredentialsError):
            AuthService(session, settings).login(EMAIL, "wrong password here")
    with factory() as session:
        tokens = AuthService(session, settings).login(EMAIL, GOOD_PASSWORD)
    assert tokens.access_token
    with factory() as session:  # success resets the counter: another full allowance is available
        for _ in range(THRESHOLD - 1):
            with pytest.raises(InvalidCredentialsError):
                AuthService(session, settings).login(EMAIL, "wrong password here")


def test_w1_the_lock_response_gives_a_retry_time(
    settings: Settings, db: tuple[Engine, sessionmaker[Session]]
) -> None:
    _engine, factory = db
    outcomes = _burst(factory, settings, "definitely the wrong password")
    locked: list[Callable[[], object]] = [
        lambda o=o: o for o in outcomes if isinstance(o, AccountLockedError)
    ]
    assert locked
    for error in outcomes:
        if isinstance(error, AccountLockedError):
            assert error.headers is not None
            assert 0 < int(error.headers["Retry-After"]) <= settings.lockout_minutes * 60
