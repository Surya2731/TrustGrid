"""A database that somebody else is writing to is not a fault of ours: try again (FND-07)."""

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from helpers import make_app
from incident_helpers import sign_in
from trustgrid.schemas.user import Role


def test_fnd_07_a_locked_database_is_answered_with_try_again(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path}/t.db"
    app = make_app(db_url=url, data_dir=tmp_path)
    client = TestClient(app, raise_server_exceptions=False)
    admin = sign_in(client, app, Role.ADMIN)
    with app.state.engine.connect() as connection:  # do not wait 5 seconds in a test
        connection.execute(text("PRAGMA busy_timeout=50"))
    other = sqlite3.connect(tmp_path / "t.db", isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    try:
        busy = client.post("/api/v1/organizations", json={"name": "Acme"}, headers=admin)
    finally:
        other.execute("ROLLBACK")
        other.close()

    assert busy.status_code == 503, busy.text
    assert busy.json()["code"] == "database_busy"
    assert int(busy.headers["Retry-After"]) > 0
    assert "sqlite" not in busy.text.lower()
    again = client.post("/api/v1/organizations", json={"name": "Acme"}, headers=admin)
    assert again.status_code == 201


@pytest.mark.parametrize("why", ["no such table: users", "disk I/O error"])
def test_fnd_07_any_other_database_error_is_still_an_error_of_ours(why: str) -> None:
    app = make_app()

    def broken() -> None:
        raise OperationalError("SELECT 1", {}, sqlite3.OperationalError(why))

    app.add_api_route("/broken", broken)
    answer = TestClient(app, raise_server_exceptions=False).get("/broken")
    assert answer.status_code == 500
    assert answer.json()["code"] != "database_busy"
    assert why not in answer.text
