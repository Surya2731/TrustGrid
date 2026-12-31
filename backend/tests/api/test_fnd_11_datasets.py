"""FND-11: list datasets, purge one, and keep real and generated data apart."""

from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import GOOD_PASSWORD, add_user
from trustgrid.datagen import generate, load_into_database
from trustgrid.db.models import DatasetPurgeRecord, EventRecord, IdentityRecord, ImportRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

DATASETS = "/api/v1/datasets"
AD_CSV = "SamAccountName,DisplayName\njdoe,John Doe\nasmith,Ann Smith\n"
AWS_CSV = "user,arn\nalice,arn:aws:iam::1:user/alice\n"


def login_as(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    token = client.post("/api/v1/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login_as(client, app, Role.ADMIN)


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login_as(client, app, Role.ANALYST)


@pytest.fixture
def viewer(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login_as(client, app, Role.VIEWER)


def ingest(client: TestClient, headers: dict[str, str], body: str, fmt: str, **params: str) -> Any:
    return client.post(
        "/api/v1/imports",
        params={"import_type": "identities", "source_format": fmt, **params},
        content=body,
        headers={**headers, "Content-Type": "text/csv"},
    )


def seed_demo(app: FastAPI) -> None:
    with session_scope(app.state.session_factory) as session:
        load_into_database(session, generate(seed=1, profile="small"))


def purge(client: TestClient, headers: dict[str, str], **params: str) -> Any:
    return client.delete(DATASETS, params=params, headers=headers)


def counts(app: FastAPI) -> dict[str, int]:
    with session_scope(app.state.session_factory) as session:
        real = session.scalars(select(IdentityRecord).where(IdentityRecord.synthetic.is_(False)))
        fake = session.scalars(select(IdentityRecord).where(IdentityRecord.synthetic.is_(True)))
        return {
            "real": len(list(real)),
            "synthetic": len(list(fake)),
            "events": len(list(session.scalars(select(EventRecord)))),
            "imports": len(list(session.scalars(select(ImportRecord)))),
            "purges": len(list(session.scalars(select(DatasetPurgeRecord)))),
        }


# FND-11-T05 -------------------------------------------------------------------------------------
def test_fnd_11_t05_imported_rows_are_real_and_generated_rows_are_synthetic(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    seed_demo(app)
    with session_scope(app.state.session_factory) as session:
        flags = {r.source: r.synthetic for r in session.scalars(select(IdentityRecord))}
        import_flags = {r.synthetic for r in session.scalars(select(ImportRecord))}
    assert flags["ad"] is False
    assert any(flag is True for source, flag in flags.items() if source != "ad")
    assert import_flags == {False}


def test_fnd_11_t05_a_file_cannot_claim_to_be_synthetic(
    client: TestClient, app: FastAPI, analyst: dict[str, str]
) -> None:
    csv = "source,external_id,name,synthetic\nhr,1,Alice,true\n"
    reply = client.post(
        "/api/v1/imports?import_type=identities",
        content=csv,
        headers={**analyst, "Content-Type": "text/csv"},
    )
    assert reply.json()["created"] == 1
    assert counts(app)["real"] == 1
    assert counts(app)["synthetic"] == 0


# Listing ----------------------------------------------------------------------------------------
def test_fnd_11_datasets_are_listed_with_their_kind_and_size(
    client: TestClient, app: FastAPI, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    ingest(client, analyst, AWS_CSV, "aws_iam")
    seed_demo(app)
    body = client.get(DATASETS, headers=viewer).json()
    by_key = {(d["kind"], d["source"]): d for d in body["items"]}
    assert by_key[("real", "ad")]["identities"] == 2
    assert by_key[("real", "aws")]["identities"] == 1
    assert by_key[("real", "ad")]["imports"] == 1
    synthetic = by_key[("synthetic", None)]
    assert synthetic["identities"] >= 30
    assert synthetic["events"] > 0
    assert set(by_key) == {("real", "ad"), ("real", "aws"), ("synthetic", None)}


def test_fnd_11_an_empty_database_lists_no_datasets(
    client: TestClient, viewer: dict[str, str]
) -> None:
    assert client.get(DATASETS, headers=viewer).json() == {"items": []}


# FND-11-T04 -------------------------------------------------------------------------------------
def test_fnd_11_t04_purging_a_real_dataset_removes_its_records_and_audits_it(
    client: TestClient, app: FastAPI, analyst: dict[str, str], admin: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    ingest(client, analyst, AWS_CSV, "aws_iam")
    seed_demo(app)
    before = counts(app)

    reply = purge(client, admin, kind="real", source="ad", confirm="ad")
    assert reply.status_code == 200
    body = reply.json()
    assert (body["kind"], body["source"]) == ("real", "ad")
    assert (body["identities_deleted"], body["imports_deleted"], body["events_deleted"]) == (
        2,
        1,
        0,
    )

    after = counts(app)
    assert after["real"] == before["real"] - 2  # only the AD identities went
    assert after["synthetic"] == before["synthetic"]
    assert after["events"] == before["events"]
    assert after["imports"] == before["imports"] - 1
    listed = client.get("/api/v1/identities", params={"source": "ad"}, headers=admin).json()
    assert listed["total"] == 0
    assert (
        client.get("/api/v1/identities", params={"source": "aws"}, headers=admin).json()["total"]
        == 1
    )

    with session_scope(app.state.session_factory) as session:
        record = session.scalars(select(DatasetPurgeRecord)).one()
        admin_id = body["purge_id"]
        assert record.id == admin_id
        assert (record.kind, record.source) == ("real", "ad")
        assert (record.identities_deleted, record.imports_deleted) == (2, 1)
        assert record.purged_by
        assert record.purged_at is not None


def test_fnd_11_t04_purging_generated_data_leaves_real_data_alone(
    client: TestClient, app: FastAPI, analyst: dict[str, str], admin: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    seed_demo(app)
    before = counts(app)
    body = purge(client, admin, kind="synthetic", confirm="synthetic").json()
    assert body["source"] is None
    assert body["identities_deleted"] == before["synthetic"]
    assert body["events_deleted"] == before["events"]
    after = counts(app)
    assert (after["synthetic"], after["events"]) == (0, 0)
    assert after["real"] == before["real"] == 2
    assert after["imports"] == before["imports"]  # the real import record stays


def test_fnd_11_t04_purge_reports_no_such_dataset(
    client: TestClient, app: FastAPI, admin: dict[str, str]
) -> None:
    reply = purge(client, admin, kind="real", source="nothing", confirm="nothing")
    assert reply.status_code == 404
    assert reply.json()["code"] == "not_found"
    assert counts(app)["purges"] == 0


def test_fnd_11_a_second_purge_of_the_same_dataset_finds_nothing(
    client: TestClient, analyst: dict[str, str], admin: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    assert purge(client, admin, kind="real", source="ad", confirm="ad").status_code == 200
    assert purge(client, admin, kind="real", source="ad", confirm="ad").status_code == 404


def test_fnd_11_the_dataset_can_be_imported_again_after_a_purge(
    client: TestClient, analyst: dict[str, str], admin: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    purge(client, admin, kind="real", source="ad", confirm="ad")
    again = ingest(client, analyst, AD_CSV, "active_directory").json()
    assert (again["created"], again["updated"], again["unchanged"]) == (2, 0, 0)


@pytest.mark.parametrize(
    "params",
    [
        {"kind": "real", "source": "ad"},  # no confirmation
        {"kind": "real", "source": "ad", "confirm": "other"},  # wrong confirmation
        {"kind": "real", "confirm": "ad"},  # real data needs a source
        {"kind": "synthetic", "source": "ad", "confirm": "synthetic"},  # synthetic takes no source
        {"kind": "synthetic", "confirm": "ad"},
        {"kind": "everything", "confirm": "everything"},
        {"source": "ad", "confirm": "ad"},
        {},
        {"kind": "real", "source": "", "confirm": ""},
        {"kind": "real", "source": "x" * 65, "confirm": "x" * 65},
    ],
)
def test_fnd_11_a_purge_must_be_exact_and_confirmed(
    client: TestClient,
    app: FastAPI,
    analyst: dict[str, str],
    admin: dict[str, str],
    params: dict[str, str],
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    seed_demo(app)
    before = counts(app)
    reply = purge(client, admin, **params)
    assert reply.status_code == 422
    assert counts(app) == before  # nothing was deleted


def test_fnd_11_only_an_admin_may_purge(
    client: TestClient, app: FastAPI, analyst: dict[str, str], viewer: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    params = {"kind": "real", "source": "ad", "confirm": "ad"}
    assert client.delete(DATASETS, params=params).status_code == 401
    assert purge(client, viewer, **params).status_code == 403
    assert purge(client, analyst, **params).status_code == 403
    assert counts(app)["real"] == 2


def test_fnd_11_any_signed_in_role_can_list_datasets(
    client: TestClient, viewer: dict[str, str]
) -> None:
    assert client.get(DATASETS).status_code == 401
    assert client.get(DATASETS, headers=viewer).status_code == 200


def test_fnd_11_a_source_name_that_looks_like_sql_is_just_text(
    client: TestClient, app: FastAPI, analyst: dict[str, str], admin: dict[str, str]
) -> None:
    ingest(client, analyst, AD_CSV, "active_directory")
    evil = "x' OR '1'='1"
    reply = purge(client, admin, kind="real", source=evil, confirm=evil)
    assert reply.status_code in {404, 422}
    assert counts(app)["real"] == 2


def test_fnd_11_the_purge_is_atomic(
    client: TestClient,
    app: FastAPI,
    analyst: dict[str, str],
    admin: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from trustgrid.db import repositories

    ingest(client, analyst, AD_CSV, "active_directory")
    before = counts(app)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(repositories.PurgeRepository, "record", boom)
    reply = purge(client, admin, kind="real", source="ad", confirm="ad")
    assert reply.status_code == 500
    assert counts(app) == before  # no half-purge: the deletes rolled back too


def test_fnd_11_purge_is_in_openapi(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    assert {"get", "delete"} <= set(spec["paths"]["/api/v1/datasets"])


def test_fnd_11_health_says_whether_real_data_mode_is_on(client: TestClient, tmp_path: Any) -> None:
    from helpers import make_app

    assert client.get("/api/v1/health").json()["data_mode"] == "demo"
    data = tmp_path / "data"
    real = make_app(real_data_mode=True, data_dir=data, db_url=f"sqlite:///{data / 'r.db'}")
    with TestClient(real) as running:
        assert running.get("/api/v1/health").json()["data_mode"] == "real"
    real.state.engine.dispose()
