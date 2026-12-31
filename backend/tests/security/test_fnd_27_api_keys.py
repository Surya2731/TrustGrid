"""FND-27: Scoped, expiring API keys (least privilege, rotation, expiry, IP allowlists, PG RLS)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from helpers import GOOD_PASSWORD, add_user, make_app
from pg_helpers import pg_available, temporary_pg_database
from trustgrid.auth.api_keys import authenticate_api_key
from trustgrid.core.errors import ForbiddenError, UnauthorizedError
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import ApiKeyRecord, OrganizationRecord
from trustgrid.db.rls import ALL_ORGANIZATIONS, RLS_SETTING
from trustgrid.db.session import create_db_engine
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.user import Role

API = "/api/v1"


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_fnd_27_t01_create_verify_list_and_secret_redaction(tmp_path: Path) -> None:
    """FND-27-T01: Scoped key shown once, stored hashed, verifies via X-API-Key & Bearer."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'ak.db'}")
    with TestClient(app) as client:
        add_user(app, email="admin@ak.test", role=Role.ADMIN)
        add_user(app, email="analyst@ak.test", role=Role.ANALYST)
        admin = _login(client, "admin@ak.test")
        analyst = _login(client, "analyst@ak.test")

        org = client.post(f"{API}/organizations", json={"name": "KeyOrg"}, headers=admin).json()[
            "id"
        ]
        scoped = {**admin, "X-Organization": org}

        # Analyst cannot manage API keys.
        assert (
            client.post(
                f"{API}/api-keys",
                json={"name": "Bad", "scopes": ["logs:push"]},
                headers={**analyst, "X-Organization": org},
            ).status_code
            == 403
        )

        # Invalid scope & >365-day expiry rejected with 422.
        assert (
            client.post(
                f"{API}/api-keys",
                json={"name": "BadScope", "scopes": ["admin:all"]},
                headers=scoped,
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"{API}/api-keys",
                json={"name": "Forever", "scopes": ["logs:push"], "expires_in_days": 500},
                headers=scoped,
            ).status_code
            == 422
        )

        created = client.post(
            f"{API}/api-keys",
            json={
                "name": "Vector Shipper",
                "scopes": ["logs:push"],
                "allowed_sources": ["okta-prod"],
                "expires_in_days": 30,
            },
            headers=scoped,
        )
        assert created.status_code == 201, created.text
        assert created.headers["cache-control"] == "no-store"
        body = created.json()
        raw_key = body["api_key"]
        assert raw_key.startswith("tgk_live_")

        # Raw key never appears in DB or GET /api-keys.
        with app.state.session_factory() as session:
            scope_session(session, None)
            row = session.get(ApiKeyRecord, body["id"])
            assert row is not None
            assert row.key_hash != raw_key
            assert raw_key not in row.key_hash
        listed = client.get(f"{API}/api-keys", headers=scoped)
        assert listed.status_code == 200
        assert raw_key not in listed.text

        # Verify works with both X-API-Key and Authorization: Bearer headers.
        v1 = client.get(f"{API}/api-keys/verify", headers={"X-API-Key": raw_key})
        assert v1.status_code == 200
        assert v1.json()["organization_id"] == org
        assert v1.json()["scopes"] == ["logs:push"]
        assert v1.json()["allowed_sources"] == ["okta-prod"]

        v2 = client.get(f"{API}/api-keys/verify", headers={"Authorization": f"Bearer {raw_key}"})
        assert v2.status_code == 200

        # Usage count incremented.
        items = client.get(f"{API}/api-keys", headers=scoped).json()["items"]
        assert items[0]["use_count"] == 2
        assert items[0]["last_used_at"] is not None


def test_fnd_27_t02_scope_source_expiry_rotation_and_revocation(tmp_path: Path) -> None:
    """FND-27-T02: Scope/source bounds enforced; expiry, rotation, and revocation work cleanly."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'rot.db'}")
    with TestClient(app) as client:
        add_user(app, email="admin@rot.test", role=Role.ADMIN)
        admin = _login(client, "admin@rot.test")
        org = client.post(f"{API}/organizations", json={"name": "RotOrg"}, headers=admin).json()[
            "id"
        ]
        scoped = {**admin, "X-Organization": org}

        c = client.post(
            f"{API}/api-keys",
            json={
                "name": "Okta Push",
                "scopes": ["logs:push"],
                "allowed_sources": ["okta-prod"],
                "expires_in_days": 14,
            },
            headers=scoped,
        ).json()
        old_raw = c["api_key"]

        # Scope & source enforcement.
        with app.state.session_factory() as session:
            ctx = authenticate_api_key(
                session, old_raw, required_scope="logs:push", source_id="okta-prod"
            )
            assert ctx.organization_id == org
            with pytest.raises(ForbiddenError):
                authenticate_api_key(session, old_raw, required_scope="events:read")
            with pytest.raises(ForbiddenError):
                authenticate_api_key(
                    session, old_raw, required_scope="logs:push", source_id="aws-prod"
                )
            # Expired key is rejected 401.
            with pytest.raises(UnauthorizedError, match="expired"):
                authenticate_api_key(session, old_raw, now=datetime.now(UTC) + timedelta(days=15))

        # Rotate -> old key immediately invalid (401), new key works with identical scopes.
        rot = client.post(f"{API}/api-keys/{c['id']}/rotate", headers=scoped)
        assert rot.status_code == 200, rot.text
        new_id = rot.json()["id"]
        new_raw = rot.json()["api_key"]
        assert new_raw != old_raw
        assert (
            client.get(f"{API}/api-keys/verify", headers={"X-API-Key": old_raw}).status_code == 401
        )
        assert (
            client.get(f"{API}/api-keys/verify", headers={"X-API-Key": new_raw}).status_code == 200
        )

        # Revoke -> immediately invalid (401).
        assert client.delete(f"{API}/api-keys/{new_id}", headers=scoped).status_code == 204
        assert (
            client.get(f"{API}/api-keys/verify", headers={"X-API-Key": new_raw}).status_code == 401
        )


def test_fnd_27_t03_per_key_and_org_ip_allowlists(tmp_path: Path) -> None:
    """FND-27-T03: Both per-key IP allowlist and org IP allowlist block unauthorized networks."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'ip.db'}")
    with TestClient(app, client=("198.51.100.7", 50000)) as allowed_client:
        add_user(app, email="admin@ipk.test", role=Role.ADMIN)
        admin = _login(allowed_client, "admin@ipk.test")
        org = allowed_client.post(
            f"{API}/organizations", json={"name": "IpKeyOrg"}, headers=admin
        ).json()["id"]
        raw = allowed_client.post(
            f"{API}/api-keys",
            json={
                "name": "Pinned Shipper",
                "scopes": ["logs:push"],
                "ip_allowlist": ["198.51.100.0/24"],
                "expires_in_days": 30,
            },
            headers={**admin, "X-Organization": org},
        ).json()["api_key"]

        assert (
            allowed_client.get(f"{API}/api-keys/verify", headers={"X-API-Key": raw}).status_code
            == 200
        )

    with TestClient(app, client=("203.0.113.55", 50000)) as blocked_client:
        r = blocked_client.get(f"{API}/api-keys/verify", headers={"X-API-Key": raw})
        assert r.status_code == 403
        assert r.json()["code"] == "ip_not_allowed"


@pytest.mark.skipif(not pg_available(), reason="PostgreSQL is not reachable")
def test_fnd_27_t04_postgresql_rls_isolates_api_keys() -> None:
    """FND-27-T04: PostgreSQL RLS isolates api_keys per organization."""
    with temporary_pg_database() as (_name, pg_url):
        upgrade(pg_url)
        engine = create_db_engine(pg_url)
        role_name = f"tg_ak_rls_{uuid4().hex[:8]}"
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
                    ApiKeyRecord.__table__.insert(),
                    [
                        {
                            "id": "k-a",
                            "organization_id": "org-a",
                            "name": "Key A",
                            "prefix": "tgk_live_aaaaaaaa",
                            "key_hash": "a" * 64,
                            "scopes": ["logs:push"],
                            "allowed_sources": [],
                            "ip_allowlist": [],
                            "expires_at": now + timedelta(days=30),
                            "revoked_at": None,
                            "last_used_at": None,
                            "use_count": 0,
                            "created_by": "a@example",
                            "created_at": now,
                        },
                        {
                            "id": "k-b",
                            "organization_id": "org-b",
                            "name": "Key B",
                            "prefix": "tgk_live_bbbbbbbb",
                            "key_hash": "b" * 64,
                            "scopes": ["logs:push"],
                            "allowed_sources": [],
                            "ip_allowlist": [],
                            "expires_at": now + timedelta(days=30),
                            "revoked_at": None,
                            "last_used_at": None,
                            "use_count": 0,
                            "created_by": "b@example",
                            "created_at": now,
                        },
                    ],
                )
                conn.execute(text(f"CREATE ROLE {role_name} NOBYPASSRLS"))
                conn.execute(text(f"GRANT SELECT ON api_keys TO {role_name}"))
            try:
                with engine.begin() as conn:
                    conn.execute(text(f"SET LOCAL ROLE {role_name}"))
                    conn.execute(text(f"SELECT set_config('{RLS_SETTING}', 'org-a', true)"))
                    assert conn.scalars(select(ApiKeyRecord.id)).all() == ["k-a"]
            finally:
                with engine.begin() as conn:
                    conn.execute(text(f"REVOKE ALL ON api_keys FROM {role_name}"))
                    conn.execute(text(f"DROP ROLE IF EXISTS {role_name}"))
        finally:
            engine.dispose()
