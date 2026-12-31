"""FND-09: the imports table is migrated, and a failed import leaves nothing behind."""

from pathlib import Path

import pytest
from sqlalchemy import inspect

from helpers import make_settings
from trustgrid.db.base import Base
from trustgrid.db.models import IdentityRecord
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope
from trustgrid.ingest.service import ImportService


def test_fnd_09_imports_table_has_a_migration(tmp_path: Path) -> None:
    from trustgrid.db.migrate import upgrade

    url = f"sqlite:///{tmp_path / 'm.db'}"
    upgrade(url)
    engine = create_db_engine(url)
    try:
        columns = {c["name"] for c in inspect(engine).get_columns("imports")}
    finally:
        engine.dispose()
    assert {
        "id",
        "import_type",
        "status",
        "file_sha256",
        "created",
        "updated",
        "unchanged",
        "errors",
    } <= columns


def test_fnd_09_a_database_failure_midway_leaves_no_partial_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(db_url=f"sqlite:///{tmp_path / 'a.db'}")
    engine = create_db_engine(settings.db_url)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)

    from trustgrid.db import repositories

    def explode(self: object, identities: list[object]) -> None:
        raise RuntimeError("disk failure")

    monkeypatch.setattr(repositories.IdentityRepository, "add_many", explode)
    data = b"source,external_id,name\nidp,1,A\nidp,2,B\n"
    with pytest.raises(RuntimeError), session_scope(factory) as session:
        ImportService(session, settings).run(
            user_id="u",
            import_type="identities",
            file_format="csv",
            data=data,
            filename=None,
            strict=False,
        )
    with session_scope(factory) as session:
        assert session.query(IdentityRecord).count() == 0
    engine.dispose()


def test_fnd_09_bulk_repository_methods(tmp_path: Path) -> None:
    from trustgrid.core.errors import ConflictError
    from trustgrid.db.repositories import IdentityRepository
    from trustgrid.schemas.identity import Identity

    engine = create_db_engine(f"sqlite:///{tmp_path / 'b.db'}")
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    people = [
        Identity(source="idp", external_id=f"u{i}", name=f"U{i}", synthetic=False) for i in range(5)
    ]
    with session_scope(factory) as session:
        repo = IdentityRepository(session)
        repo.add_many([])  # nothing to do is fine
        repo.add_many(people)
        assert repo.count() == 5
        rows = repo.existing_by_key({"idp"})
        assert set(rows) == {("idp", f"u{i}") for i in range(5)}
        assert rows[("idp", "u0")].name == "U0"
        assert repo.existing_by_key({"other"}) == {}
        changed = Identity(
            id=rows[("idp", "u1")].id, source="idp", external_id="u1", name="New", synthetic=False
        )
        repo.update_many([])
        repo.update_many([changed])
        assert repo.existing_by_key({"idp"})[("idp", "u1")].name == "New"
    with pytest.raises(ConflictError), session_scope(factory) as session:
        IdentityRepository(session).add_many([people[0].model_copy(update={"id": "x" * 36})])
    engine.dispose()


def test_fnd_09_two_imports_at_once_both_succeed(tmp_path: Path) -> None:
    """Imports queue behind each other instead of colliding on the single database writer."""
    import threading

    from fastapi.testclient import TestClient

    from helpers import GOOD_PASSWORD, add_user, make_app
    from trustgrid.schemas.user import Role

    app = make_app(db_url=f"sqlite:///{tmp_path / 'c.db'}")
    results: dict[int, tuple[int, int]] = {}
    with TestClient(app) as client:
        add_user(app, email="a@example.com", role=Role.ANALYST)
        token = client.post(
            "/api/v1/auth/login", json={"email": "a@example.com", "password": GOOD_PASSWORD}
        )
        headers = {
            "Authorization": f"Bearer {token.json()['access_token']}",
            "Content-Type": "text/csv",
        }

        def upload(n: int) -> None:
            body = "source,external_id,name\n" + "".join(f"s{n},u{i},N{i}\n" for i in range(3000))
            response = client.post(
                "/api/v1/imports",
                params={"import_type": "identities"},
                content=body,
                headers=headers,
            )
            results[n] = (response.status_code, response.json().get("created", -1))

        threads = [threading.Thread(target=upload, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert results == dict.fromkeys(range(4), (202, 3000))
