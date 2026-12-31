"""FND-24: Per-organization access policies (IP allowlist, session cap, required MFA, PG RLS)."""

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from helpers import GOOD_PASSWORD, add_user, make_app
from pg_helpers import pg_available, temporary_pg_database
from trustgrid.auth.totp import code_at, step_of
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import AuthSessionRecord, OrganizationPolicyRecord, OrganizationRecord
from trustgrid.db.rls import ALL_ORGANIZATIONS, RLS_SETTING
from trustgrid.db.session import create_db_engine
from trustgrid.schemas.user import Role

API = "/api/v1"


def _login(
    client: TestClient, email: str, password: str = GOOD_PASSWORD
) -> tuple[int, dict[str, object]]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": password})
    return r.status_code, r.json()


def _bearer(token_body: dict[str, object]) -> dict[str, str]:
    return {"Authorization": f"Bearer {token_body['access_token']}"}


def test_fnd_24_t01_ip_allowlist_enforced_on_login_requests_and_refresh(tmp_path: Path) -> None:
    """FND-24-T01: Org IP allowlist blocks outside IPs on login, API calls, and refresh."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'ip.db'}")
    with TestClient(app, client=("198.51.100.10", 50000)) as allowed_client:
        add_user(app, email="admin@pol.test", role=Role.ADMIN)
        _, admin_tok = _login(allowed_client, "admin@pol.test")
        admin = _bearer(admin_tok)

        org_a = allowed_client.post(
            f"{API}/organizations", json={"name": "Alpha"}, headers=admin
        ).json()["id"]
        org_b = allowed_client.post(
            f"{API}/organizations", json={"name": "Beta"}, headers=admin
        ).json()["id"]
        add_user(app, email="alice@alpha.test", role=Role.ENTERPRISE, organization_id=org_a)
        add_user(app, email="bob@beta.test", role=Role.ENTERPRISE, organization_id=org_b)

        # Configure Alpha IP allowlist to 198.51.100.0/24 and IPv6 2001:db8::/32.
        put = allowed_client.put(
            f"{API}/organizations/{org_a}/policy",
            json={
                "ip_allowlist": ["198.51.100.0/24", "2001:db8::/32"],
                "session_max_hours": None,
                "access_token_minutes": None,
                "require_mfa": False,
            },
            headers=admin,
        )
        assert put.status_code == 200, put.text
        assert put.json()["ip_allowlist"] == ["198.51.100.0/24", "2001:db8::/32"]

        # Alice can sign in and access API from an allowed IP.
        status, alice_tok = _login(allowed_client, "alice@alpha.test")
        assert status == 200
        alice = _bearer(alice_tok)
        assert allowed_client.get(f"{API}/identities", headers=alice).status_code == 200

    # From a disallowed IP: Alice is blocked on login, existing token use, and refresh.
    with TestClient(app, client=("203.0.113.99", 50000)) as blocked_client:
        status, body = _login(blocked_client, "alice@alpha.test")
        assert status == 403
        assert body["code"] == "ip_not_allowed"

        # Existing token issued while inside the allowlist is also immediately refused.
        r_api = blocked_client.get(f"{API}/identities", headers=alice)
        assert r_api.status_code == 403
        assert r_api.json()["code"] == "ip_not_allowed"

        # Refresh token from disallowed IP is also refused.
        r_ref = blocked_client.post(
            f"{API}/auth/refresh", json={"refresh_token": alice_tok["refresh_token"]}
        )
        assert r_ref.status_code == 403
        assert r_ref.json()["code"] == "ip_not_allowed"

        # Wrong password still returns 401 (no account enumeration leak).
        bad_status, _ = _login(blocked_client, "alice@alpha.test", password="wrong password here")
        assert bad_status == 401

        # Org B (no allowlist) and platform staff are completely unaffected.
        bob_status, _ = _login(blocked_client, "bob@beta.test")
        assert bob_status == 200
        adm_status, _ = _login(blocked_client, "admin@pol.test")
        assert adm_status == 200

    # Default TestClient ("testclient", non-IP) fails closed for org with allowlist.
    with TestClient(app) as non_ip_client:
        status, body = _login(non_ip_client, "alice@alpha.test")
        assert status == 403
        assert body["code"] == "ip_not_allowed"


def test_fnd_24_t02_session_length_and_access_token_caps(tmp_path: Path) -> None:
    """FND-24-T02: Org session_max_hours & access_token_minutes tighten platform defaults."""
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'ttl.db'}",
        access_token_minutes=30,
        session_max_days=7,
    )
    with TestClient(app) as client:
        add_user(app, email="admin@ttl.test", role=Role.ADMIN)
        _, adm = _login(client, "admin@ttl.test")
        admin = _bearer(adm)

        org = client.post(f"{API}/organizations", json={"name": "ShortTTL"}, headers=admin).json()[
            "id"
        ]
        add_user(app, email="user@short.test", role=Role.CUSTOMER, organization_id=org)

        # Cap access token to 5 min and session to 2 hours.
        put = client.put(
            f"{API}/organizations/{org}/policy",
            json={
                "ip_allowlist": [],
                "session_max_hours": 2,
                "access_token_minutes": 5,
                "require_mfa": False,
            },
            headers=admin,
        )
        assert put.status_code == 200, put.text

        status, tok = _login(client, "user@short.test")
        assert status == 200
        assert int(tok["expires_in"]) <= 5 * 60  # type: ignore[arg-type]

        # Backdate session creation by 3 hours -> exceeds org's 2-hour cap -> token & refresh fail.
        with app.state.session_factory() as session:
            row = session.scalars(
                select(AuthSessionRecord).order_by(AuthSessionRecord.created_at.desc())
            ).first()
            assert row is not None
            row.created_at = datetime.now(UTC) - timedelta(hours=3)
            session.commit()

        assert client.get(f"{API}/identities", headers=_bearer(tok)).status_code == 401
        assert (
            client.post(
                f"{API}/auth/refresh", json={"refresh_token": tok["refresh_token"]}
            ).status_code
            == 401
        )

        # Org policy cannot extend platform ceiling (requesting 60 min stays capped at 30 min).
        client.put(
            f"{API}/organizations/{org}/policy",
            json={
                "ip_allowlist": [],
                "session_max_hours": 720,
                "access_token_minutes": 60,
                "require_mfa": False,
            },
            headers=admin,
        )
        _, tok2 = _login(client, "user@short.test")
        assert int(tok2["expires_in"]) <= 30 * 60  # type: ignore[arg-type]


def test_fnd_24_t03_per_org_required_mfa_enforced_and_cleared_on_enrolment(tmp_path: Path) -> None:
    """FND-24-T03: Org require_mfa restricts users until MFA is enrolled; other orgs unaffected."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'mfa.db'}", require_mfa_for=[])
    with TestClient(app) as client:
        add_user(app, email="admin@mfa.test", role=Role.ADMIN)
        _, adm = _login(client, "admin@mfa.test")
        admin = _bearer(adm)

        org_mfa = client.post(
            f"{API}/organizations", json={"name": "StrictOrg"}, headers=admin
        ).json()["id"]
        org_free = client.post(
            f"{API}/organizations", json={"name": "FreeOrg"}, headers=admin
        ).json()["id"]
        add_user(app, email="strict@org.test", role=Role.CUSTOMER, organization_id=org_mfa)
        add_user(app, email="free@org.test", role=Role.CUSTOMER, organization_id=org_free)

        client.put(
            f"{API}/organizations/{org_mfa}/policy",
            json={"ip_allowlist": [], "require_mfa": True},
            headers=admin,
        )

        # StrictOrg user gets mfa_enrolment_required on permissioned routes.
        _, strict_tok = _login(client, "strict@org.test")
        strict_hdr = _bearer(strict_tok)
        r = client.get(f"{API}/identities", headers=strict_hdr)
        assert r.status_code == 403
        assert r.json()["code"] == "mfa_enrolment_required"

        # FreeOrg user is not restricted.
        _, free_tok = _login(client, "free@org.test")
        assert client.get(f"{API}/identities", headers=_bearer(free_tok)).status_code == 200

        # StrictOrg user enrols MFA -> immediately allowed to access routes.
        setup = client.post(f"{API}/auth/mfa/setup", headers=strict_hdr).json()
        confirm = client.post(
            f"{API}/auth/mfa/confirm",
            json={"code": code_at(setup["secret"], step_of(time.time()))},
            headers=strict_hdr,
        )
        assert confirm.status_code == 200
        assert client.get(f"{API}/identities", headers=strict_hdr).status_code == 200


def test_fnd_24_t04_policy_validation_rbac_and_audit_trail(tmp_path: Path) -> None:
    """FND-24-T04: Invalid CIDRs rejected, non-admins refused, and policy updates audited."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'val.db'}")
    with TestClient(app) as client:
        add_user(app, email="admin@val.test", role=Role.ADMIN)
        add_user(app, email="analyst@val.test", role=Role.ANALYST)
        _, adm = _login(client, "admin@val.test")
        _, ana = _login(client, "analyst@val.test")
        admin, analyst = _bearer(adm), _bearer(ana)

        org = client.post(f"{API}/organizations", json={"name": "ValOrg"}, headers=admin).json()[
            "id"
        ]

        # Analyst can read policy (ORGANIZATIONS_READ) but cannot modify it (403).
        assert client.get(f"{API}/organizations/{org}/policy", headers=analyst).status_code == 200
        assert (
            client.put(
                f"{API}/organizations/{org}/policy",
                json={"ip_allowlist": ["10.0.0.0/8"]},
                headers=analyst,
            ).status_code
            == 403
        )

        # Malformed CIDR is rejected.
        bad = client.put(
            f"{API}/organizations/{org}/policy",
            json={"ip_allowlist": ["not-an-ip"]},
            headers=admin,
        )
        assert bad.status_code == 422

        # Valid single IP is normalized to /32 and audited with before/after.
        ok = client.put(
            f"{API}/organizations/{org}/policy",
            json={"ip_allowlist": ["10.20.30.40"], "session_max_hours": 8, "require_mfa": True},
            headers=admin,
        )
        assert ok.status_code == 200
        assert ok.json()["ip_allowlist"] == ["10.20.30.40/32"]

        audit = client.get(
            f"{API}/audit", params={"action": "organization.policy_updated"}, headers=admin
        ).json()
        assert audit["total"] == 1
        entry = audit["items"][0]
        assert entry["before"]["require_mfa"] is False
        assert entry["after"]["require_mfa"] is True
        assert entry["after"]["ip_allowlist"] == ["10.20.30.40/32"]


@pytest.mark.skipif(not pg_available(), reason="PostgreSQL is not reachable")
def test_fnd_24_t05_postgresql_rls_isolates_organization_policies() -> None:
    """FND-24-T05: PostgreSQL RLS prevents one tenant from reading another's access policy."""
    with temporary_pg_database() as (_name, pg_url):
        upgrade(pg_url)
        engine = create_db_engine(pg_url)
        try:
            now = datetime.now(UTC)
            role_name = f"tg_pol_rls_{uuid4().hex[:8]}"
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
                    OrganizationPolicyRecord.__table__.insert(),
                    [
                        {
                            "organization_id": "org-a",
                            "ip_allowlist": ["10.1.0.0/16"],
                            "session_max_hours": 4,
                            "access_token_minutes": 10,
                            "require_mfa": True,
                            "updated_by": "admin@a.test",
                            "updated_at": now,
                        },
                        {
                            "organization_id": "org-b",
                            "ip_allowlist": ["10.2.0.0/16"],
                            "session_max_hours": 12,
                            "access_token_minutes": 15,
                            "require_mfa": False,
                            "updated_by": "admin@b.test",
                            "updated_at": now,
                        },
                    ],
                )
                conn.execute(text(f"CREATE ROLE {role_name} NOBYPASSRLS"))
                conn.execute(text(f"GRANT SELECT ON organization_policies TO {role_name}"))

            try:
                with engine.begin() as conn:
                    conn.execute(text(f"SET LOCAL ROLE {role_name}"))
                    conn.execute(text(f"SELECT set_config('{RLS_SETTING}', 'org-a', true)"))
                    visible = conn.scalars(select(OrganizationPolicyRecord.organization_id)).all()
                    assert visible == ["org-a"]
            finally:
                with engine.begin() as conn:
                    conn.execute(text(f"REVOKE ALL ON organization_policies FROM {role_name}"))
                    conn.execute(text(f"DROP ROLE IF EXISTS {role_name}"))
        finally:
            engine.dispose()
