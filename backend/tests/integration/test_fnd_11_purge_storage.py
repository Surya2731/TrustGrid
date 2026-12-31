"""FND-11-T04, storage level: purged values are gone from the database file and its WAL."""

from pathlib import Path

from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.db.migrate import upgrade
from trustgrid.schemas.user import Role

MARKER = "purge-marker-91c2e"


def _bytes(path: Path) -> bytes:
    return path.read_bytes() if path.exists() else b""


def test_fnd_11_purged_values_are_gone_from_the_database_file_and_wal(tmp_path: Path) -> None:
    data = tmp_path / "data"
    db = data / "real.db"
    app = make_app(real_data_mode=True, data_dir=data, db_url=f"sqlite:///{db}")
    add_user(app, email="admin@example.com", role=Role.ADMIN)
    rows = "".join(f"hr,{n},Person {MARKER} {n},{MARKER}-{n}@corp.example\n" for n in range(200))
    with TestClient(app) as client:
        token = client.post(
            "/api/v1/auth/login", json={"email": "admin@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        reply = client.post(
            "/api/v1/imports?import_type=identities",
            content="source,external_id,name,owner\n" + rows,
            headers={**headers, "Content-Type": "text/csv"},
        )
        assert reply.json()["created"] == 200
        # Sanity: the marker really is in the files before the purge.
        assert MARKER.encode() in _bytes(db) + _bytes(Path(f"{db}-wal"))

        purge = client.delete(
            "/api/v1/datasets",
            params={"kind": "real", "source": "hr", "confirm": "hr"},
            headers=headers,
        )
        assert purge.status_code == 200
        assert purge.json()["identities_deleted"] == 200

        for name in (db, Path(f"{db}-wal"), Path(f"{db}-shm")):
            assert MARKER.encode() not in _bytes(name), f"{name.name} still holds the purged data"
    app.state.engine.dispose()
    assert MARKER.encode() not in _bytes(db)


def test_fnd_11_the_purge_table_is_migrated(tmp_path: Path) -> None:
    from sqlalchemy import inspect

    from trustgrid.db.session import create_db_engine

    url = f"sqlite:///{tmp_path / 'm.db'}"
    upgrade(url)
    engine = create_db_engine(url)
    try:
        columns = {c["name"] for c in inspect(engine).get_columns("dataset_purges")}
    finally:
        engine.dispose()
    assert {
        "id",
        "kind",
        "source",
        "identities_deleted",
        "imports_deleted",
        "events_deleted",
        "purged_by",
        "purged_at",
    } <= columns
