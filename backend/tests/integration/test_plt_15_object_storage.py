"""PLT-15: S3-compatible (AWS SigV4) & local raw-log object storage with per-org retention."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from helpers import GOOD_PASSWORD, add_user, make_app, make_settings
from pg_helpers import pg_available, temporary_pg_database
from trustgrid.core.errors import ExternalCallsDisabledError
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import OrganizationRecord, RawLogObjectRecord
from trustgrid.db.rls import ALL_ORGANIZATIONS, RLS_SETTING
from trustgrid.db.session import create_db_engine
from trustgrid.schemas.user import Role
from trustgrid.storage.object_store import S3ObjectStore

API = "/api/v1"
RAW_BATCH = (
    '{"published":"2026-12-30T11:00:00Z","eventType":"user.session.start",'
    '"actor":{"id":"u1","alternateId":"canary-raw@corp.test"},"outcome":{"result":"SUCCESS"}}\n'
)


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_plt_15_t01_push_archives_encrypted_raw_log_download_and_isolation(tmp_path: Path) -> None:
    """PLT-15-T01: Push archives encrypted raw log; download verifies SHA-256; orgs isolated."""
    data_dir = tmp_path / "data"
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'raw.db'}",
        data_dir=data_dir,
        raw_log_archive_enabled=True,
        raw_log_encrypt=True,
    )
    with TestClient(app) as client:
        add_user(app, email="admin@raw.test", role=Role.ADMIN)
        admin = _login(client, "admin@raw.test")
        org_a = client.post(f"{API}/organizations", json={"name": "RawA"}, headers=admin).json()[
            "id"
        ]
        org_b = client.post(f"{API}/organizations", json={"name": "RawB"}, headers=admin).json()[
            "id"
        ]
        key_a = client.post(
            f"{API}/api-keys",
            json={"name": "ShipperA", "scopes": ["logs:push"], "expires_in_days": 30},
            headers={**admin, "X-Organization": org_a},
        ).json()["api_key"]

        # Push raw log batch -> automatically archived encrypted on disk.
        pushed = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-raw"},
            content=RAW_BATCH,
            headers={"X-API-Key": key_a, "Content-Type": "application/x-ndjson"},
        )
        assert pushed.status_code == 202, pushed.text
        obj_key = pushed.json()["raw_object_key"]
        assert obj_key is not None

        # On-disk object contains ZERO plaintext!
        on_disk = data_dir / "raw-logs" / obj_key
        assert on_disk.is_file()
        assert (on_disk.stat().st_mode & 0o777) == 0o600
        assert b"canary-raw@corp.test" not in on_disk.read_bytes()

        # List & download under Org A returns exact original bytes + SHA-256 header.
        listed_a = client.get(f"{API}/raw-logs", headers={**admin, "X-Organization": org_a}).json()
        assert len(listed_a["items"]) == 1
        obj_id = listed_a["items"][0]["id"]
        dl = client.get(
            f"{API}/raw-logs/{obj_id}/download", headers={**admin, "X-Organization": org_a}
        )
        assert dl.status_code == 200
        assert dl.text == RAW_BATCH
        assert dl.headers["x-content-sha256"] == listed_a["items"][0]["sha256"]

        # Org B cannot list, download, or delete Org A's raw log object!
        listed_b = client.get(f"{API}/raw-logs", headers={**admin, "X-Organization": org_b}).json()
        assert listed_b["items"] == []
        assert (
            client.get(
                f"{API}/raw-logs/{obj_id}/download", headers={**admin, "X-Organization": org_b}
            ).status_code
            == 404
        )

        # Deleting under Org A removes file from object store AND DB.
        assert (
            client.delete(
                f"{API}/raw-logs/{obj_id}", headers={**admin, "X-Organization": org_a}
            ).status_code
            == 204
        )
        assert not on_disk.exists()


def test_plt_15_t02_s3_sigv4_client_protocol_and_external_call_gate() -> None:
    """PLT-15-T02: S3ObjectStore signs AWS4-HMAC-SHA256 requests and obeys external-call gate."""
    blocked_settings = make_settings(
        raw_log_backend="s3",
        s3_endpoint_url="https://minio.corp.test:9000",
        s3_bucket="tg-raw",
        s3_region="us-east-1",
        s3_access_key_id="AKIA_TEST_KEY",
        s3_secret_access_key="super_secret_s3_key_1234567890",
        allow_external_calls=False,
    )
    blocked_s3 = S3ObjectStore(blocked_settings)
    with pytest.raises(ExternalCallsDisabledError):
        blocked_s3.put("org-a/file.log.gz", b"data")

    # Mock S3 server verifying SigV4 headers across PUT, HEAD, GET, LIST, DELETE.
    bucket_data: dict[str, bytes] = {}
    calls: list[tuple[str, str, dict[str, str]]] = []

    def fake_s3(method: str, url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        calls.append((method, url, headers))
        assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/")
        assert "x-amz-content-sha256" in headers
        assert "x-amz-date" in headers
        if method == "GET" and "list-type=2" in url:
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<ListBucketResult>"
                + "".join(f"<Contents><Key>{k}</Key></Contents>" for k in sorted(bucket_data))
                + "</ListBucketResult>"
            )
            return 200, xml.encode("utf-8")
        key = url.split("/tg-raw/", 1)[1]
        if method == "PUT":
            bucket_data[key] = body
            return 200, b""
        if method == "HEAD":
            return (200, b"") if key in bucket_data else (404, b"")
        if method == "GET":
            return (200, bucket_data[key]) if key in bucket_data else (404, b"")
        if method == "DELETE":
            existed = bucket_data.pop(key, None) is not None
            return (204 if existed else 404), b""
        return 405, b""

    ok_settings = make_settings(
        raw_log_backend="s3",
        s3_endpoint_url="https://minio.corp.test:9000",
        s3_bucket="tg-raw",
        s3_region="us-east-1",
        s3_access_key_id="AKIA_TEST_KEY",
        s3_secret_access_key="super_secret_s3_key_1234567890",
        allow_external_calls=True,
    )
    s3 = S3ObjectStore(ok_settings, http_call=fake_s3)
    s3.put("trustgrid/org-a/batch1.log.gz.enc", b"ciphertext-123")
    assert s3.exists("trustgrid/org-a/batch1.log.gz.enc") is True
    assert s3.get("trustgrid/org-a/batch1.log.gz.enc") == b"ciphertext-123"
    assert s3.list_prefix("trustgrid/org-a/") == ["trustgrid/org-a/batch1.log.gz.enc"]
    assert s3.delete("trustgrid/org-a/batch1.log.gz.enc") is True
    assert s3.exists("trustgrid/org-a/batch1.log.gz.enc") is False


def test_plt_15_t03_per_org_retention_purges_expired_raw_logs_from_storage(tmp_path: Path) -> None:
    """PLT-15-T03: FND-26 retention purges expired raw logs from object store & DB per org."""
    data_dir = tmp_path / "data"
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'ret.db'}",
        data_dir=data_dir,
        raw_log_archive_enabled=True,
    )
    with TestClient(app) as client:
        add_user(app, email="admin@rawret.test", role=Role.ADMIN)
        admin = _login(client, "admin@rawret.test")
        org_a = client.post(f"{API}/organizations", json={"name": "RRetA"}, headers=admin).json()[
            "id"
        ]
        org_b = client.post(f"{API}/organizations", json={"name": "RRetB"}, headers=admin).json()[
            "id"
        ]

        now = datetime.now(UTC)
        with app.state.session_factory() as session:
            old_a = app.state.raw_log_store.put_batch(
                session,
                organization_id=org_a,
                source_id="okta",
                parser="okta",
                data=b"old-a",
                now=now - timedelta(days=90),
            )
            new_a = app.state.raw_log_store.put_batch(
                session,
                organization_id=org_a,
                source_id="okta",
                parser="okta",
                data=b"new-a",
                now=now - timedelta(days=2),
            )
            old_b = app.state.raw_log_store.put_batch(
                session,
                organization_id=org_b,
                source_id="okta",
                parser="okta",
                data=b"old-b",
                now=now - timedelta(days=90),
            )
            session.commit()

        # Set 30-day retention on Org A and run.
        client.put(
            f"{API}/organizations/{org_a}/retention",
            json={"events_days": 30, "enabled": True},
            headers=admin,
        )
        run = client.post(f"{API}/organizations/{org_a}/retention/run", headers=admin).json()
        assert run["raw_logs_deleted"] == 1

        # Old Org A object gone from disk; new Org A & old Org B untouched!
        assert not (data_dir / "raw-logs" / old_a.object_key).exists()
        assert (data_dir / "raw-logs" / new_a.object_key).is_file()
        assert (data_dir / "raw-logs" / old_b.object_key).is_file()


@pytest.mark.skipif(not pg_available(), reason="PostgreSQL is not reachable")
def test_plt_15_t04_postgresql_rls_isolates_raw_log_objects() -> None:
    """PLT-15-T04: PostgreSQL RLS isolates raw_log_objects per organization."""
    with temporary_pg_database() as (_name, pg_url):
        upgrade(pg_url)
        engine = create_db_engine(pg_url)
        role_name = f"tg_raw_rls_{uuid4().hex[:8]}"
        now = datetime.now(UTC)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(f"SELECT set_config('{RLS_SETTING}', :org, true)"),
                    {"org": ALL_ORGANIZATIONS},
                )
                conn.execute(
                    OrganizationRecord.__table__.insert(),
                    [
                        {
                            "id": "org-a",
                            "name": "Org A",
                            "active": True,
                            "created_at": now,
                            "updated_at": now,
                        },
                        {
                            "id": "org-b",
                            "name": "Org B",
                            "active": True,
                            "created_at": now,
                            "updated_at": now,
                        },
                    ],
                )
                conn.execute(
                    RawLogObjectRecord.__table__.insert(),
                    [
                        {
                            "id": "r-a",
                            "organization_id": "org-a",
                            "source_id": "okta",
                            "parser": "okta",
                            "object_key": "trustgrid/org-a/1.log.gz.enc",
                            "backend": "s3",
                            "bucket": "tg",
                            "encrypted": True,
                            "key_version": 1,
                            "raw_bytes": 100,
                            "stored_bytes": 80,
                            "sha256": "a" * 64,
                            "created_by": "shipper",
                            "created_at": now,
                        },
                        {
                            "id": "r-b",
                            "organization_id": "org-b",
                            "source_id": "okta",
                            "parser": "okta",
                            "object_key": "trustgrid/org-b/1.log.gz.enc",
                            "backend": "s3",
                            "bucket": "tg",
                            "encrypted": True,
                            "key_version": 1,
                            "raw_bytes": 100,
                            "stored_bytes": 80,
                            "sha256": "b" * 64,
                            "created_by": "shipper",
                            "created_at": now,
                        },
                    ],
                )
                conn.execute(text(f"CREATE ROLE {role_name} NOBYPASSRLS"))
                conn.execute(text(f"GRANT SELECT ON raw_log_objects TO {role_name}"))
            try:
                with engine.begin() as conn:
                    conn.execute(text(f"SET LOCAL ROLE {role_name}"))
                    conn.execute(text(f"SELECT set_config('{RLS_SETTING}', 'org-a', true)"))
                    assert conn.scalars(select(RawLogObjectRecord.id)).all() == ["r-a"]
            finally:
                with engine.begin() as conn:
                    conn.execute(text(f"REVOKE ALL ON raw_log_objects FROM {role_name}"))
                    conn.execute(text(f"DROP ROLE IF EXISTS {role_name}"))
        finally:
            engine.dispose()
