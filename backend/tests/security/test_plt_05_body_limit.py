"""PLT-05: a request larger than it needs to be is refused before it fills the memory."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user
from trustgrid.api.app import create_app
from trustgrid.api.bodylimit import MAX_BODY_BYTES
from trustgrid.core.config import Settings
from trustgrid.db.base import Base
from trustgrid.schemas.user import Role

LOGIN = "/api/v1/auth/login"
JSON = {"content-type": "application/json"}


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    settings = Settings(
        jwt_secret="s" * 40, db_url=f"sqlite:///{tmp_path / 'b.db'}", data_dir=tmp_path
    )
    app = create_app(settings)
    Base.metadata.create_all(app.state.engine)
    with TestClient(app) as opened:
        yield opened


def test_a_long_announced_body_is_refused(client: TestClient) -> None:
    answer = client.post(LOGIN, content=b"x" * (MAX_BODY_BYTES + 1), headers=JSON)
    assert answer.status_code == 413
    assert answer.json()["code"] == "payload_too_large"
    assert answer.headers["X-Content-Type-Options"] == "nosniff"


def test_an_endless_body_is_read_only_up_to_the_limit(client: TestClient) -> None:
    def pieces() -> Iterator[bytes]:  # no Content-Length, as a stranger would do it
        for _ in range(64):
            yield b"x" * (MAX_BODY_BYTES // 4)

    assert client.post(LOGIN, content=pieces(), headers=JSON).status_code == 413


def test_a_body_of_exactly_the_limit_is_read(client: TestClient) -> None:
    start, end = b'{"email":"a@b.test","password":"', b'"}'
    body = start + b"x" * (MAX_BODY_BYTES - len(start) - len(end)) + end
    assert client.post(LOGIN, content=body, headers=JSON).status_code == 422  # too long a password


def test_an_ordinary_request_is_untouched(client: TestClient) -> None:
    wrong = {"email": "nobody@example.test", "password": "wrong"}
    assert client.post(LOGIN, json=wrong).status_code == 401


def test_a_route_for_files_keeps_its_own_limit(client: TestClient) -> None:
    app = client.app
    limit = app.state.settings.import_max_bytes  # type: ignore[attr-defined]
    assert limit > 2 * MAX_BODY_BYTES
    add_user(app, "admin@example.test", role=Role.ADMIN)
    token = client.post(LOGIN, json={"email": "admin@example.test", "password": GOOD_PASSWORD})
    headers = {"Authorization": f"Bearer {token.json()['access_token']}", **JSON}
    url = "/api/v1/events/ingest?parser=okta&source_id=okta-prod"
    fits = client.post(url, content=b"[" + b" " * (2 * MAX_BODY_BYTES) + b"]", headers=headers)
    assert fits.status_code == 202, fits.text
    too_long = client.post(url, content=b" " * (limit + 1), headers=headers)
    assert too_long.status_code == 413
    assert too_long.json()["details"] == {"limit_bytes": limit}
