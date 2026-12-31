"""FND-22: SAML 2.0 Service Provider and SCIM 2.0 directory provisioning security tests."""

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4
from xml.etree import ElementTree as ET

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from helpers import GOOD_PASSWORD, add_user, make_app
from pg_helpers import pg_available, temporary_pg_database
from trustgrid.auth.saml import (
    NS_SAML,
    NS_SAMLP,
    STATUS_SUCCESS,
    sign_saml_assertion_xml,
)
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import OrganizationRecord, SamlProviderRecord, ScimTokenRecord
from trustgrid.db.rls import ALL_ORGANIZATIONS, RLS_SETTING
from trustgrid.db.session import create_db_engine
from trustgrid.schemas.user import Role

API = "/api/v1"


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_idp_keypair() -> tuple[rsa.RSAPrivateKey, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    cert_pem = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.acme.test")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.acme.test")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode("ascii")
    )
    return key, cert_pem


def _build_signed_saml_response(
    key: rsa.RSAPrivateKey,
    *,
    issuer: str,
    sp_entity_id: str,
    acs_url: str,
    email: str,
    groups: list[str],
    assertion_id: str | None = None,
    not_on_or_after: datetime | None = None,
    tamper_after_sign: bool = False,
) -> str:
    now = datetime.now(UTC)
    aid = assertion_id or f"_assert_{uuid4().hex}"
    exp = not_on_or_after or (now + timedelta(minutes=5))

    resp = ET.Element(
        f"{{{NS_SAMLP}}}Response",
        {"ID": f"_resp_{uuid4().hex}", "Version": "2.0", "Destination": acs_url},
    )
    status = ET.SubElement(resp, f"{{{NS_SAMLP}}}Status")
    ET.SubElement(status, f"{{{NS_SAMLP}}}StatusCode", {"Value": STATUS_SUCCESS})

    assertion = ET.SubElement(resp, f"{{{NS_SAML}}}Assertion", {"ID": aid, "Version": "2.0"})
    iss = ET.SubElement(assertion, f"{{{NS_SAML}}}Issuer")
    iss.text = issuer
    subj = ET.SubElement(assertion, f"{{{NS_SAML}}}Subject")
    nid = ET.SubElement(subj, f"{{{NS_SAML}}}NameID")
    nid.text = email
    cond = ET.SubElement(
        assertion,
        f"{{{NS_SAML}}}Conditions",
        {
            "NotBefore": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "NotOnOrAfter": exp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    )
    aud_rest = ET.SubElement(cond, f"{{{NS_SAML}}}AudienceRestriction")
    aud = ET.SubElement(aud_rest, f"{{{NS_SAML}}}Audience")
    aud.text = sp_entity_id

    stmt = ET.SubElement(assertion, f"{{{NS_SAML}}}AttributeStatement")
    a_email = ET.SubElement(stmt, f"{{{NS_SAML}}}Attribute", {"Name": "email"})
    v_email = ET.SubElement(a_email, f"{{{NS_SAML}}}AttributeValue")
    v_email.text = email
    a_grp = ET.SubElement(stmt, f"{{{NS_SAML}}}Attribute", {"Name": "groups"})
    for g in groups:
        vg = ET.SubElement(a_grp, f"{{{NS_SAML}}}AttributeValue")
        vg.text = g

    sign_saml_assertion_xml(assertion, key)
    if tamper_after_sign:
        v_email.text = "attacker@evil.test"
    return base64.b64encode(ET.tostring(resp, encoding="utf-8")).decode("ascii")


def test_fnd_22_t01_saml_signed_assertion_login_metadata_and_start(tmp_path: Path) -> None:
    """FND-22-T01: Signed SAML 2.0 assertion provisions org user, maps role, and issues tokens."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'saml.db'}")
    key, cert_pem = _make_idp_keypair()

    with TestClient(app) as client:
        add_user(app, email="admin@saml.test", role=Role.ADMIN)
        admin = _login(client, "admin@saml.test")
        org = client.post(f"{API}/organizations", json={"name": "SamlOrg"}, headers=admin).json()[
            "id"
        ]
        acs_url = f"https://tg.test/api/v1/auth/saml/{org}/acs"
        sp_id = f"https://tg.test/sp/{org}"
        idp_id = "https://idp.acme.test/entity"

        # Tenant SAML provider cannot map to platform staff role (admin -> 422).
        bad_map = client.put(
            f"{API}/organizations/{org}/saml",
            json={
                "entity_id": idp_id,
                "sso_url": "https://idp.acme.test/sso",
                "idp_cert_pem": cert_pem,
                "sp_entity_id": sp_id,
                "acs_url": acs_url,
                "role_map": {"Admins": "admin"},
                "enabled": True,
            },
            headers=admin,
        )
        assert bad_map.status_code == 422

        # Valid tenant role map succeeds.
        cfg = client.put(
            f"{API}/organizations/{org}/saml",
            json={
                "entity_id": idp_id,
                "sso_url": "https://idp.acme.test/sso",
                "idp_cert_pem": cert_pem,
                "sp_entity_id": sp_id,
                "acs_url": acs_url,
                "role_map": {"Acme SecOps": "enterprise", "Acme Viewers": "customer"},
                "enabled": True,
            },
            headers=admin,
        )
        assert cfg.status_code == 200, cfg.text
        assert cfg.json()["has_certificate"] is True

        # SP Metadata XML & Start redirect URL.
        meta = client.get(f"{API}/auth/saml/{org}/metadata")
        assert meta.status_code == 200
        assert sp_id in meta.text
        assert acs_url in meta.text

        start = client.get(f"{API}/auth/saml/{org}/start", params={"relay_state": "/home"})
        assert start.status_code == 200
        assert start.json()["redirect_url"].startswith("https://idp.acme.test/sso?SAMLRequest=")

        # Post valid RSA-SHA256 signed SAMLResponse -> issues Bearer tokens for enterprise user.
        saml_b64 = _build_signed_saml_response(
            key,
            issuer=idp_id,
            sp_entity_id=sp_id,
            acs_url=acs_url,
            email="sso-alice@acme.test",
            groups=["Acme SecOps"],
        )
        acs = client.post(f"{API}/auth/saml/{org}/acs", json={"saml_response": saml_b64})
        assert acs.status_code == 200, acs.text
        tok = acs.json()["access_token"]
        me = client.get(f"{API}/users/me", headers={"Authorization": f"Bearer {tok}"}).json()
        assert me["email"] == "sso-alice@acme.test"
        assert me["role"] == "enterprise"
        assert me["organization_id"] == org


def test_fnd_22_t02_saml_rejects_tamper_wrong_key_expiry_replay_xxe_and_unmapped_group(
    tmp_path: Path,
) -> None:
    """FND-22-T02: Tampered XML, wrong cert, expired assertion, replay, XXE, unmapped group 401."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'samlsec.db'}")
    key, cert_pem = _make_idp_keypair()
    wrong_key, _ = _make_idp_keypair()

    with TestClient(app) as client:
        add_user(app, email="admin@ssec.test", role=Role.ADMIN)
        admin = _login(client, "admin@ssec.test")
        org = client.post(f"{API}/organizations", json={"name": "SecSaml"}, headers=admin).json()[
            "id"
        ]
        acs_url = f"https://tg.test/api/v1/auth/saml/{org}/acs"
        sp_id = f"https://tg.test/sp/{org}"
        idp_id = "https://idp.sec.test"

        client.put(
            f"{API}/organizations/{org}/saml",
            json={
                "entity_id": idp_id,
                "sso_url": "https://idp.sec.test/sso",
                "idp_cert_pem": cert_pem,
                "sp_entity_id": sp_id,
                "acs_url": acs_url,
                "role_map": {"Allowed": "customer"},
                "enabled": True,
            },
            headers=admin,
        )

        # 1. Tampered assertion after signing -> digest mismatch -> 401.
        tampered = _build_signed_saml_response(
            key,
            issuer=idp_id,
            sp_entity_id=sp_id,
            acs_url=acs_url,
            email="u@sec.test",
            groups=["Allowed"],
            tamper_after_sign=True,
        )
        assert (
            client.post(f"{API}/auth/saml/{org}/acs", json={"saml_response": tampered}).status_code
            == 401
        )

        # 2. Signed with wrong IdP private key -> 401.
        wrong_sig = _build_signed_saml_response(
            wrong_key,
            issuer=idp_id,
            sp_entity_id=sp_id,
            acs_url=acs_url,
            email="u@sec.test",
            groups=["Allowed"],
        )
        assert (
            client.post(f"{API}/auth/saml/{org}/acs", json={"saml_response": wrong_sig}).status_code
            == 401
        )

        # 3. Expired assertion -> 401.
        expired = _build_signed_saml_response(
            key,
            issuer=idp_id,
            sp_entity_id=sp_id,
            acs_url=acs_url,
            email="u@sec.test",
            groups=["Allowed"],
            not_on_or_after=datetime.now(UTC) - timedelta(minutes=10),
        )
        assert (
            client.post(f"{API}/auth/saml/{org}/acs", json={"saml_response": expired}).status_code
            == 401
        )

        # 4. XXE DOCTYPE/ENTITY payload -> refused 401 before parsing.
        xxe = base64.b64encode(
            b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Response>&xxe;</Response>'
        ).decode("ascii")
        assert (
            client.post(f"{API}/auth/saml/{org}/acs", json={"saml_response": xxe}).status_code
            == 401
        )

        # 5. Unmapped group -> fail closed 401.
        unmapped = _build_signed_saml_response(
            key,
            issuer=idp_id,
            sp_entity_id=sp_id,
            acs_url=acs_url,
            email="u@sec.test",
            groups=["UnmappedGroup"],
        )
        assert (
            client.post(f"{API}/auth/saml/{org}/acs", json={"saml_response": unmapped}).status_code
            == 401
        )

        # 6. Replay of a valid assertion ID -> first succeeds, second rejected 401!
        valid = _build_signed_saml_response(
            key,
            issuer=idp_id,
            sp_entity_id=sp_id,
            acs_url=acs_url,
            email="replay@sec.test",
            groups=["Allowed"],
            assertion_id="_fixed_replay_id_1",
        )
        assert (
            client.post(f"{API}/auth/saml/{org}/acs", json={"saml_response": valid}).status_code
            == 200
        )
        assert (
            client.post(f"{API}/auth/saml/{org}/acs", json={"saml_response": valid}).status_code
            == 401
        )


def test_fnd_22_t03_scim_provisioning_immediate_session_revocation_and_isolation(
    tmp_path: Path,
) -> None:
    """FND-22-T03: SCIM 2.0 CRUD, filter, cross-org isolation, and instant session revocation."""
    app = make_app(db_url=f"sqlite:///{tmp_path / 'scim.db'}")
    with TestClient(app) as client:
        add_user(app, email="admin@scim.test", role=Role.ADMIN)
        admin = _login(client, "admin@scim.test")
        org_a = client.post(f"{API}/organizations", json={"name": "ScimA"}, headers=admin).json()[
            "id"
        ]
        org_b = client.post(f"{API}/organizations", json={"name": "ScimB"}, headers=admin).json()[
            "id"
        ]

        # Create SCIM tokens for Org A and Org B.
        tok_a = client.post(
            f"{API}/organizations/{org_a}/scim-tokens", json={"name": "Okta A"}, headers=admin
        ).json()
        tok_b = client.post(
            f"{API}/organizations/{org_b}/scim-tokens", json={"name": "Okta B"}, headers=admin
        ).json()
        hdr_a = {"Authorization": f"Bearer {tok_a['token']}"}
        hdr_b = {"Authorization": f"Bearer {tok_b['token']}"}

        # Listing SCIM tokens never reveals raw token again.
        listed = client.get(f"{API}/organizations/{org_a}/scim-tokens", headers=admin)
        assert tok_a["token"] not in listed.text

        # Missing or invalid SCIM token returns 401.
        assert client.get(f"{API}/scim/v2/Users").status_code == 401
        assert (
            client.get(
                f"{API}/scim/v2/Users", headers={"Authorization": "Bearer bogus"}
            ).status_code
            == 401
        )

        # Provision user in Org A trying to request "admin" role -> clamped safely to "customer"!
        created = client.post(
            f"{API}/scim/v2/Users",
            json={
                "userName": "hire@scima.test",
                "active": True,
                "roles": [{"value": "admin"}],
            },
            headers=hdr_a,
        )
        assert created.status_code == 201, created.text
        uid = created.json()["id"]
        assert created.json()["roles"][0]["value"] == "customer"

        # Filter by userName works in Org A; Org B cannot see or touch Org A's user!
        filtered = client.get(
            f"{API}/scim/v2/Users",
            params={"filter": 'userName eq "hire@scima.test"'},
            headers=hdr_a,
        ).json()
        assert filtered["totalResults"] == 1
        assert client.get(f"{API}/scim/v2/Users/{uid}", headers=hdr_b).status_code == 404
        assert client.delete(f"{API}/scim/v2/Users/{uid}", headers=hdr_b).status_code == 404

        # Give the user a real active session, then deactivate via SCIM PATCH -> instant revocation!
        add_user(app, email="active@scima.test", role=Role.ENTERPRISE, organization_id=org_a)
        user_hdr = _login(client, "active@scima.test")
        assert client.get(f"{API}/users/me", headers=user_hdr).status_code == 200

        active_id = client.get(
            f"{API}/scim/v2/Users",
            params={"filter": 'userName eq "active@scima.test"'},
            headers=hdr_a,
        ).json()["Resources"][0]["id"]

        patched = client.patch(
            f"{API}/scim/v2/Users/{active_id}",
            json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
            headers=hdr_a,
        )
        assert patched.status_code == 200
        assert patched.json()["active"] is False
        # Existing JWT is IMMEDIATELY invalid!
        assert client.get(f"{API}/users/me", headers=user_hdr).status_code == 401

        # Revoking SCIM token immediately stops directory access.
        assert (
            client.delete(
                f"{API}/organizations/{org_a}/scim-tokens/{tok_a['id']}", headers=admin
            ).status_code
            == 204
        )
        assert client.get(f"{API}/scim/v2/Users", headers=hdr_a).status_code == 401


@pytest.mark.skipif(not pg_available(), reason="PostgreSQL is not reachable")
def test_fnd_22_t04_postgresql_rls_isolates_saml_and_scim_tables() -> None:
    """FND-22-T04: PostgreSQL RLS isolates saml_providers and scim_tokens per organization."""
    with temporary_pg_database() as (_name, pg_url):
        upgrade(pg_url)
        engine = create_db_engine(pg_url)
        role_name = f"tg_saml_rls_{uuid4().hex[:8]}"
        now = datetime.now(UTC)
        _key, cert_pem = _make_idp_keypair()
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
                    SamlProviderRecord.__table__.insert(),
                    [
                        {
                            "id": "sp-a",
                            "organization_id": "org-a",
                            "entity_id": "https://a.idp",
                            "sso_url": "https://a.idp/sso",
                            "idp_cert_pem": cert_pem,
                            "sp_entity_id": "https://sp/a",
                            "acs_url": "https://sp/a/acs",
                            "attribute_email": "email",
                            "attribute_groups": "groups",
                            "role_map": {},
                            "enabled": True,
                            "created_at": now,
                            "updated_at": now,
                        },
                        {
                            "id": "sp-b",
                            "organization_id": "org-b",
                            "entity_id": "https://b.idp",
                            "sso_url": "https://b.idp/sso",
                            "idp_cert_pem": cert_pem,
                            "sp_entity_id": "https://sp/b",
                            "acs_url": "https://sp/b/acs",
                            "attribute_email": "email",
                            "attribute_groups": "groups",
                            "role_map": {},
                            "enabled": True,
                            "created_at": now,
                            "updated_at": now,
                        },
                    ],
                )
                conn.execute(
                    ScimTokenRecord.__table__.insert(),
                    [
                        {
                            "id": "st-a",
                            "organization_id": "org-a",
                            "name": "Tok A",
                            "token_hash": "a" * 64,
                            "enabled": True,
                            "last_used_at": None,
                            "created_by": "a@example",
                            "created_at": now,
                        },
                        {
                            "id": "st-b",
                            "organization_id": "org-b",
                            "name": "Tok B",
                            "token_hash": "b" * 64,
                            "enabled": True,
                            "last_used_at": None,
                            "created_by": "b@example",
                            "created_at": now,
                        },
                    ],
                )
                conn.execute(text(f"CREATE ROLE {role_name} NOBYPASSRLS"))
                conn.execute(text(f"GRANT SELECT ON saml_providers, scim_tokens TO {role_name}"))
            try:
                with engine.begin() as conn:
                    conn.execute(text(f"SET LOCAL ROLE {role_name}"))
                    conn.execute(text(f"SELECT set_config('{RLS_SETTING}', 'org-a', true)"))
                    assert conn.scalars(select(SamlProviderRecord.id)).all() == ["sp-a"]
                    assert conn.scalars(select(ScimTokenRecord.id)).all() == ["st-a"]
            finally:
                with engine.begin() as conn:
                    conn.execute(
                        text(f"REVOKE ALL ON saml_providers, scim_tokens FROM {role_name}")
                    )
                    conn.execute(text(f"DROP ROLE IF EXISTS {role_name}"))
        finally:
            engine.dispose()
