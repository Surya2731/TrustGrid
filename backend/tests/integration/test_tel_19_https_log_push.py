"""TEL-19: HTTPS log push with scoped API keys, gzip zip-bomb protection, and async worker mode."""

import gzip
from pathlib import Path

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.db.models import EventRecord
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.user import Role
from trustgrid.worker.runner import Worker

API = "/api/v1"
OKTA_BATCH = (
    '{"published":"2026-12-30T10:00:00Z","eventType":"user.session.start",'
    '"actor":{"id":"u1","alternateId":"alice@corp.test"},"outcome":{"result":"SUCCESS"}}\n'
    '{"published":"2026-12-30T10:01:00Z","eventType":"user.session.start",'
    '"actor":{"id":"u2","alternateId":"bob@corp.test"},"outcome":{"result":"FAILURE"}}\n'
    "this-is-not-json\n"
)


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_tel_19_t01_plain_and_gzip_push_dedup_quarantine_and_tenant_binding(
    tmp_path: Path,
) -> None:
    """TEL-19-T01: Plain & gzip NDJSON push ingests into key's org, ignores X-Organization spoof."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'push.db'}", data_dir=tmp_path / "data")
    with TestClient(app) as client:
        add_user(app, email="admin@push.test", role=Role.ADMIN)
        admin = _login(client, "admin@push.test")
        org_a = client.post(f"{API}/organizations", json={"name": "PushA"}, headers=admin).json()[
            "id"
        ]
        org_b = client.post(f"{API}/organizations", json={"name": "PushB"}, headers=admin).json()[
            "id"
        ]

        raw_key = client.post(
            f"{API}/api-keys",
            json={
                "name": "Vector A",
                "scopes": ["logs:push"],
                "allowed_sources": ["okta-prod"],
                "expires_in_days": 30,
            },
            headers={**admin, "X-Organization": org_a},
        ).json()["api_key"]

        # 1. Push gzip-compressed batch while trying to spoof X-Organization: org_b.
        gz = gzip.compress(OKTA_BATCH.encode("utf-8"))
        r1 = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-prod"},
            content=gz,
            headers={
                "X-API-Key": raw_key,
                "Content-Type": "application/x-ndjson",
                "Content-Encoding": "gzip",
                "X-Organization": org_b,  # must be ignored!
            },
        )
        assert r1.status_code == 202, r1.text
        b1 = r1.json()
        assert b1["status"] == "accepted"
        assert b1["organization_id"] == org_a
        assert b1["accepted"] == 2
        assert b1["quarantined"] == 1
        assert b1["duplicates"] == 0

        # 2. Resending exact same batch uncompressed deduplicates all 2 valid events.
        r2 = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-prod"},
            content=OKTA_BATCH,
            headers={
                "Authorization": f"Bearer {raw_key}",
                "Content-Type": "application/x-ndjson",
            },
        )
        assert r2.status_code == 202
        b2 = r2.json()
        assert b2["accepted"] == 0
        assert b2["duplicates"] == 2

        # 3. Verify events exist ONLY in org_a, zero in org_b.
        with app.state.session_factory() as session:
            scope_session(session, None)
            a_cnt = len(
                session.scalars(
                    select(EventRecord.id).where(EventRecord.organization_id == org_a)
                ).all()
            )
            b_cnt = len(
                session.scalars(
                    select(EventRecord.id).where(EventRecord.organization_id == org_b)
                ).all()
            )
        assert a_cnt == 2
        assert b_cnt == 0


def test_tel_19_t02_zip_bomb_malformed_gzip_and_encoding_guards(tmp_path: Path) -> None:
    """TEL-19-T02: Decompression bomb rejected 413, corrupt gzip 422, bad encoding 415."""
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'bomb.db'}",
        data_dir=tmp_path / "data",
        import_max_bytes=4096,
    )
    with TestClient(app) as client:
        add_user(app, email="admin@bomb.test", role=Role.ADMIN)
        admin = _login(client, "admin@bomb.test")
        org = client.post(f"{API}/organizations", json={"name": "BombOrg"}, headers=admin).json()[
            "id"
        ]
        key = client.post(
            f"{API}/api-keys",
            json={"name": "Shipper", "scopes": ["logs:push"], "expires_in_days": 7},
            headers={**admin, "X-Organization": org},
        ).json()["api_key"]

        # Highly compressible 100 KB payload compresses to < 300 bytes -> must trigger 413!
        bomb = gzip.compress(b"A" * 100_000)
        assert len(bomb) < 1000
        r_bomb = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-prod"},
            content=bomb,
            headers={
                "X-API-Key": key,
                "Content-Type": "application/x-ndjson",
                "Content-Encoding": "gzip",
            },
        )
        assert r_bomb.status_code == 413

        # Malformed gzip -> 422.
        r_bad = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-prod"},
            content=b"not-valid-gzip",
            headers={
                "X-API-Key": key,
                "Content-Type": "application/x-ndjson",
                "Content-Encoding": "gzip",
            },
        )
        assert r_bad.status_code == 422

        # Unknown Content-Encoding -> 415.
        r_enc = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-prod"},
            content=b"{}",
            headers={
                "X-API-Key": key,
                "Content-Type": "application/json",
                "Content-Encoding": "br",
            },
        )
        assert r_enc.status_code == 415


def test_tel_19_t03_scope_source_and_prod_https_enforcement(tmp_path: Path) -> None:
    """TEL-19-T03: Wrong scope/source rejected 403; plaintext HTTP rejected 403 in prod."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'sec.db'}", data_dir=tmp_path / "data")
    with TestClient(app) as client:
        add_user(app, email="admin@secp.test", role=Role.ADMIN)
        admin = _login(client, "admin@secp.test")
        org = client.post(f"{API}/organizations", json={"name": "SecPush"}, headers=admin).json()[
            "id"
        ]
        scoped = {**admin, "X-Organization": org}

        read_only_key = client.post(
            f"{API}/api-keys",
            json={"name": "Reader", "scopes": ["events:read"], "expires_in_days": 7},
            headers=scoped,
        ).json()["api_key"]
        source_pinned_key = client.post(
            f"{API}/api-keys",
            json={
                "name": "Pinned",
                "scopes": ["logs:push"],
                "allowed_sources": ["okta-only"],
                "expires_in_days": 7,
            },
            headers=scoped,
        ).json()["api_key"]

        # Missing key -> 401.
        assert (
            client.post(
                f"{API}/ingest/push",
                params={"parser": "okta", "source_id": "okta-only"},
                content=OKTA_BATCH,
                headers={"Content-Type": "application/x-ndjson"},
            ).status_code
            == 401
        )
        # Missing logs:push scope -> 403.
        assert (
            client.post(
                f"{API}/ingest/push",
                params={"parser": "okta", "source_id": "okta-only"},
                content=OKTA_BATCH,
                headers={"X-API-Key": read_only_key, "Content-Type": "application/x-ndjson"},
            ).status_code
            == 403
        )
        # Disallowed source_id -> 403.
        assert (
            client.post(
                f"{API}/ingest/push",
                params={"parser": "okta", "source_id": "aws-other"},
                content=OKTA_BATCH,
                headers={"X-API-Key": source_pinned_key, "Content-Type": "application/x-ndjson"},
            ).status_code
            == 403
        )

    # Production mode rejects plain HTTP without X-Forwarded-Proto: https, accepts https!
    prod_app = make_app(
        db_url=f"sqlite:///{tmp_path / 'prod.db'}",
        data_dir=tmp_path / "data_prod",
        env="prod",
        require_mfa_for=[],
        mfa_encryption_key=Fernet.generate_key().decode("ascii"),
    )
    with TestClient(prod_app) as pclient:
        add_user(prod_app, email="admin@prod.test", role=Role.ADMIN)
        padmin = _login(pclient, "admin@prod.test")
        porg = pclient.post(
            f"{API}/organizations", json={"name": "ProdOrg"}, headers=padmin
        ).json()["id"]
        pkey = pclient.post(
            f"{API}/api-keys",
            json={"name": "ProdShipper", "scopes": ["logs:push"], "expires_in_days": 7},
            headers={**padmin, "X-Organization": porg},
        ).json()["api_key"]

        assert (
            pclient.post(
                f"{API}/ingest/push",
                params={"parser": "okta", "source_id": "okta-prod"},
                content=OKTA_BATCH,
                headers={"X-API-Key": pkey, "Content-Type": "application/x-ndjson"},
            ).status_code
            == 403
        )
        assert (
            pclient.post(
                f"{API}/ingest/push",
                params={"parser": "okta", "source_id": "okta-prod"},
                content=OKTA_BATCH,
                headers={
                    "X-API-Key": pkey,
                    "Content-Type": "application/x-ndjson",
                    "X-Forwarded-Proto": "https",
                },
            ).status_code
            == 202
        )


def test_tel_19_t04_async_mode_idempotency_and_worker_execution(tmp_path: Path) -> None:
    """TEL-19-T04: mode=async queues deduplicated event_ingest job processed by Worker."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'async.db'}", data_dir=tmp_path / "data")
    with TestClient(app) as client:
        add_user(app, email="admin@async.test", role=Role.ADMIN)
        admin = _login(client, "admin@async.test")
        org = client.post(f"{API}/organizations", json={"name": "AsyncOrg"}, headers=admin).json()[
            "id"
        ]
        key = client.post(
            f"{API}/api-keys",
            json={"name": "AsyncShipper", "scopes": ["logs:push"], "expires_in_days": 7},
            headers={**admin, "X-Organization": org},
        ).json()["api_key"]

        headers = {
            "X-API-Key": key,
            "Content-Type": "application/x-ndjson",
            "Idempotency-Key": "batch-0001",
        }
        r1 = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-async", "mode": "async"},
            content=OKTA_BATCH,
            headers=headers,
        )
        assert r1.status_code == 202, r1.text
        job_id = r1.json()["job_id"]
        assert job_id is not None

        # Retrying with same Idempotency-Key returns the exact same job_id!
        r2 = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-async", "mode": "async"},
            content=OKTA_BATCH,
            headers=headers,
        )
        assert r2.status_code == 202
        assert r2.json()["job_id"] == job_id

    done = Worker(app.state.session_factory, app.state.settings).run_once()
    assert done is not None
    assert done.status == "done"
    assert done.result is not None
    assert done.result["accepted"] == 2
    assert done.result["quarantined"] == 1
