"""FND-06: every route that changes something is audited, and each audited action really appears."""

import hashlib
import json
import struct
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient

import access_helpers as access
import live_helpers as live
import response_helpers as runs
from exposure_helpers import ok
from helpers import GOOD_PASSWORD, add_user, make_app
from incident_helpers import alerts, failed_logins, machine_login, store
from trustgrid.audit import coverage
from trustgrid.audit.coverage import (
    AUDITED_ROUTES,
    NOT_AUDITED_ROUTES,
    UnauditedRouteError,
    assert_all_changes_audited,
    changing_routes,
)
from trustgrid.auth.totp import code_at, step_of
from trustgrid.auth.webauthn import b64url_encode
from trustgrid.db.models import UserRecord
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"
AUDIT = f"{API}/audit"
HR = (
    "employee_id,name,email,login,status,end_date,department\n"
    "e1,Ann Lee,ann@x.test,ann,active,,it\n"
)
INTEGRATIONS = "source,external_id,vendor,name\nentra,a1,Acme,Mailer\n"


def sign_in(client: TestClient, email: str, password: str = GOOD_PASSWORD) -> Any:
    return client.post(f"{API}/auth/login", json={"email": email, "password": password})


def bearer(response: Any) -> dict[str, str]:
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _written(client: TestClient, headers: dict[str, str]) -> set[str]:
    written: set[str] = set()
    page = 1
    while True:
        got = client.get(AUDIT, headers=headers, params={"page_size": 200, "page": page}).json()
        written |= {row["action"] for row in got["items"]}
        if page * 200 >= got["total"]:
            return written
        page += 1


def _response_and_detection(folder: Path) -> set[str]:
    """Playbooks, temporary access, checks, scenarios and lists, where actions may really run."""
    runs.write(folder, runs.playbook())
    app = make_app(**{**live.ON, "action_mode": "approval", "playbooks_dir": folder})
    with TestClient(app) as client:
        add_user(app, email="admin@example.com", role=Role.ADMIN)
        add_user(app, email="analyst@example.com", role=Role.ANALYST)
        admin = bearer(sign_in(client, "admin@example.com"))
        analyst = bearer(sign_in(client, "analyst@example.com"))
        for headers in (admin, analyst):
            headers["X-Organization"] = DEFAULT_ORGANIZATION_ID
        # playbooks (RSP-01, 02, 04)
        runs.targets(app, ("account", "svc-sync"))
        case = runs.incident(app)
        runs.act(client, admin, runs.ask(client, admin, case)["id"], "reject")
        done = runs.act(client, admin, runs.ask(client, admin, case)["id"], "approve")
        runs.act(client, admin, done["id"], "rollback")
        # one run is stopped, and then everything (RSP-03)
        runs.act(client, admin, runs.ask(client, admin, case)["id"], "stop")
        for stopped in (True, False):
            body = {"stopped": stopped, "reason": "A drill"}
            ok(client.put(f"{API}/response/stop", headers=admin, json=body))
        # temporary access (IDN-14)
        ann = access.account(app)
        refused = access.asked(client, analyst, ann)
        why = {"reason": "Not needed"}
        ok(client.post(f"{access.ELEVATIONS}/{refused['id']}/reject", headers=admin, json=why))
        active = access.granted(client, analyst, admin, ann)
        ok(client.post(f"{access.ELEVATIONS}/{active['id']}/revoke", headers=admin, json=why))
        # a check through a second channel (RSP-08)
        access.simulated(app)
        check = access.verified(client, analyst)
        ok(client.post(f"{access.VERIFICATIONS}/{check}/perform", headers=analyst))
        # a scenario (PLT-04) and a reference list (TEL-13)
        assert client.post(f"{API}/scenarios/SC-02/play", headers=analyst).status_code < 300
        lists = f"{API}/reference-lists/approved_remote_tools/entries"
        added = client.post(lists, headers=admin, json={"value": "anydesk"})
        assert added.status_code == 201, added.text
        entry = added.json()["id"]
        assert client.delete(f"{lists}/{entry}", headers=admin).is_success
        # settings (UI-12) and the guided demo (UI-14)
        seen = client.get(f"{API}/settings", headers=admin).json()["version"]
        change = {"version": seen, "values": {"stale_days": 30}}
        ok(client.put(f"{API}/settings", headers=admin, json=change))
        ok(client.post(f"{API}/demo/start", headers=analyst, json={"scenario_id": "SC-01"}))
        ok(client.post(f"{API}/demo/reset", headers=analyst))
        # a real system, played by a stand-in (RSP-10): added, checked, switched on, removed
        runtime_of(app).live.send = live.World(only_reads=True).send
        connection = live.connect(client, admin, "okta")["okta"]
        gone = client.delete(f"{API}/live-connections/{connection}", headers=admin)
        assert gone.status_code == 204, gone.text
        del admin["X-Organization"]  # settings belong to none, and the demo to its own
        return _written(client, admin)


def _backup_actions(folder: Path) -> set[str]:
    """Managed backups need a file-backed database (PLT-08)."""
    app = make_app(db_url=f"sqlite:///{folder / 'bkp.db'}", backup_dir=folder / "backups")
    with TestClient(app) as client:
        add_user(app, email="admin@example.com", role=Role.ADMIN)
        admin = bearer(sign_in(client, "admin@example.com"))
        backup = ok(
            client.post(
                f"{API}/backups/run",
                json={"encrypt": True, "test_restore": False},
                headers=admin,
            )
        )
        ok(client.post(f"{API}/backups/{backup['id']}/test-restore", headers=admin))
        return _written(client, admin)


def test_fnd_06_every_route_that_changes_something_is_audited_or_has_a_reason() -> None:
    app = make_app()

    routes = changing_routes(app)

    assert routes == set(AUDITED_ROUTES) | set(NOT_AUDITED_ROUTES)
    assert not set(AUDITED_ROUTES) & set(NOT_AUDITED_ROUTES)
    assert all(reason.strip() for reason in NOT_AUDITED_ROUTES.values())
    assert all(actions for actions in AUDITED_ROUTES.values())


def test_fnd_06_a_new_changing_route_that_nobody_decided_on_stops_the_app_starting() -> None:
    app = make_app()
    app.add_api_route("/api/v1/new-thing", lambda: None, methods=["POST"])

    with pytest.raises(UnauditedRouteError, match="POST /api/v1/new-thing"):
        assert_all_changes_audited(app)


def test_fnd_06_a_list_entry_for_a_route_that_does_not_exist_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = make_app()
    monkeypatch.setitem(coverage.AUDITED_ROUTES, ("POST", "/api/v1/gone"), ("x.y",))

    with pytest.raises(UnauditedRouteError, match="no such route"):
        assert_all_changes_audited(app)


def test_fnd_06_reading_a_route_never_needs_an_entry() -> None:
    assert all(method != "GET" for method, _ in changing_routes(make_app()))


def test_fnd_06_every_action_a_route_declares_is_written_when_the_route_is_used(
    client: TestClient, app: FastAPI, tmp_path: Path
) -> None:
    add_user(app, email="admin@example.com", role=Role.ADMIN)
    add_user(app, email="analyst@example.com", role=Role.ANALYST)
    add_user(app, email="u@example.com", role=Role.VIEWER)
    admin = bearer(sign_in(client, "admin@example.com"))
    analyst = bearer(sign_in(client, "analyst@example.com"))

    # sign-in failures, and a locked-out guess
    assert sign_in(client, "u@example.com", "wrong password here").status_code == 401
    # users and organizations
    created = client.post(
        f"{API}/users",
        json={"email": "n@example.com", "password": GOOD_PASSWORD, "role": "viewer"},
        headers=admin,
    ).json()["id"]
    client.patch(f"{API}/users/{created}", json={"role": "analyst"}, headers=admin)
    client.post(f"{API}/users/{created}/reset-password", headers=admin)
    client.post(f"{API}/users/{created}/reset-mfa", headers=admin)
    with app.state.session_factory() as session:  # linked by a single sign-on (FND-16)
        session.get(UserRecord, created).sso_subject = "https://idp.example someone"
        session.commit()
    client.post(f"{API}/users/{created}/remove-sso-link", headers=admin)
    org = client.post(f"{API}/organizations", json={"name": "Acme"}, headers=admin).json()["id"]
    client.patch(f"{API}/organizations/{org}", json={"name": "Acme Ltd"}, headers=admin)
    client.put(
        f"{API}/organizations/{org}/policy",
        json={"ip_allowlist": [], "session_max_hours": 12, "require_mfa": False},
        headers=admin,
    )
    client.put(
        f"{API}/organizations/{org}/retention",
        json={"events_days": 90, "enabled": True},
        headers=admin,
    )
    client.post(f"{API}/organizations/{org}/retention/run", headers=admin)
    # SAML 2.0 & SCIM 2.0 (FND-22)
    saml_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now_utc = datetime.now(UTC)
    saml_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example")]))
        .public_key(saml_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc)
        .not_valid_after(now_utc.replace(year=now_utc.year + 1))
        .sign(saml_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode("ascii")
    )
    client.put(
        f"{API}/organizations/{org}/saml",
        json={
            "entity_id": "https://idp.example/saml",
            "sso_url": "https://idp.example/sso",
            "idp_cert_pem": saml_cert,
            "sp_entity_id": "https://tg.example/sp",
            "acs_url": f"https://tg.example/api/v1/auth/saml/{org}/acs",
            "role_map": {"Admins": "enterprise"},
            "enabled": True,
        },
        headers=admin,
    )
    scim_tok = client.post(
        f"{API}/organizations/{org}/scim-tokens",
        json={"name": "Okta SCIM"},
        headers=admin,
    ).json()
    scim_hdr = {"Authorization": f"Bearer {scim_tok['token']}"}
    scim_u = client.post(
        f"{API}/scim/v2/Users",
        json={"userName": "scim-u@acme.test", "active": True},
        headers=scim_hdr,
    ).json()["id"]
    client.patch(
        f"{API}/scim/v2/Users/{scim_u}",
        json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
        headers=scim_hdr,
    )
    client.delete(f"{API}/scim/v2/Users/{scim_u}", headers=scim_hdr)
    client.delete(f"{API}/organizations/{org}/scim-tokens/{scim_tok['id']}", headers=admin)
    # data: imports, classification, correlation decisions, bulk deletes, purge
    csv = "source,external_id,name,enabled\naws,alice,Alice Doe,true\nokta,alice2,Alice Doe,true\n"
    assert (
        client.post(
            f"{API}/imports",
            params={"import_type": "identities"},
            content=csv,
            headers={**analyst, "Content-Type": "text/csv", "X-Organization": org},
        ).status_code
        == 202
    )
    client.post(
        f"{API}/imports",
        params={"import_type": "hr"},
        content=HR,
        headers={**analyst, "Content-Type": "text/csv", "X-Organization": org},
    )
    client.post(
        f"{API}/imports",
        params={"import_type": "integrations"},
        content=INTEGRATIONS,
        headers={**analyst, "Content-Type": "text/csv", "X-Organization": org},
    )
    scoped = {"X-Organization": org}
    client.post(f"{API}/identities/classify", headers={**analyst, **scoped})
    ids = [
        i["id"]
        for i in client.get(f"{API}/identities", headers={**analyst, **scoped}).json()["items"]
    ]
    pair = {"identity_id": ids[0], "others": [ids[1]]}
    client.post(
        f"{API}/identities/correlation-decisions",
        json={**pair, "decision": "unlinked"},
        headers={**analyst, **scoped},
    )
    client.request(
        "DELETE",
        f"{API}/identities/correlation-decisions",
        json=pair,
        headers={**analyst, **scoped},
    )
    client.post(  # logs in (TEL-02)
        f"{API}/events/ingest",
        params={"parser": "okta", "source_id": "okta-prod"},
        content='{"published": "2026-12-01T00:00:00Z", "eventType": "a.b", "actor": {"id": "u"}}',
        headers={**analyst, **scoped, "Content-Type": "application/json"},
    )
    client.post(  # background jobs (PLT-09)
        f"{API}/jobs/events-ingest",
        params={"parser": "okta", "source_id": "okta-prod"},
        content='{"published": "2026-12-01T00:00:00Z", "eventType": "a.b", "actor": {"id": "u"}}',
        headers={**analyst, **scoped, "Content-Type": "application/json"},
    )
    client.post(f"{API}/jobs/detect", headers={**analyst, **scoped})
    client.post(f"{API}/jobs/recompute-risk", headers={**analyst, **scoped})
    client.post(f"{API}/keys/rotate", headers=admin)
    client.post(f"{API}/keys/rewrap", headers=admin)
    ak_created = client.post(
        f"{API}/api-keys",
        json={"name": "Shipper", "scopes": ["logs:push"], "expires_in_days": 30},
        headers={**admin, **scoped},
    ).json()
    client.post(
        f"{API}/ingest/push",
        params={"parser": "okta", "source_id": "okta-shipper"},
        content='{"published": "2026-12-01T00:00:00Z", "eventType": "a.b", "actor": {"id": "u"}}',
        headers={"X-API-Key": ak_created["api_key"], "Content-Type": "application/json"},
    )
    with app.state.session_factory() as session:
        archived = app.state.raw_log_store.put_batch(
            session,
            organization_id=org,
            source_id="okta-shipper",
            parser="okta",
            data=b'{"published":"2026-12-01T00:00:00Z"}\n',
            created_by="admin@example.com",
        )
        session.commit()
    client.delete(f"{API}/raw-logs/{archived.id}", headers={**admin, **scoped})
    ak_rot = client.post(
        f"{API}/api-keys/{ak_created['id']}/rotate", headers={**admin, **scoped}
    ).json()["id"]
    client.delete(f"{API}/api-keys/{ak_rot}", headers={**admin, **scoped})
    siem = client.post(
        f"{API}/audit/exports",
        json={"name": "File SIEM", "kind": "jsonl_file", "url": "siem.jsonl", "format": "json"},
        headers={**admin, **scoped},
    ).json()["id"]
    client.patch(
        f"{API}/audit/exports/{siem}",
        json={"format": "cef"},
        headers={**admin, **scoped},
    )
    client.post(f"{API}/audit/exports/{siem}/run", headers={**admin, **scoped})
    client.delete(f"{API}/audit/exports/{siem}", headers={**admin, **scoped})
    client.post(  # an organization with its first administrator (FND-19)
        f"{API}/organizations/onboard",
        json={"name": "Globex", "admin_email": "o@globex.test"},
        headers=admin,
    )
    collector = client.post(  # a collector's whole life (TEL-17)
        f"{API}/collectors",
        json={"pack_id": "okta", "name": "Okta", "source_id": "okta-files"},
        headers={**admin, **scoped},
    ).json()["id"]
    own = f"{API}/collectors/{collector}"
    client.patch(own, json={"interval_minutes": 60}, headers={**admin, **scoped})
    client.post(f"{own}/run", headers={**analyst, **scoped})
    client.post(
        f"{own}/files", params={"filename": "a.json"}, content="[]", headers={**analyst, **scoped}
    )
    client.delete(own, headers={**admin, **scoped})
    now = datetime.now(UTC)
    store(app, [*machine_login(now), *failed_logins(now, "ann")], org)  # alerts (TEL-09)
    client.post(f"{API}/alerts/detect", headers={**analyst, **scoped})
    found = alerts(client, {**analyst, **scoped})
    single = next(a for a in found if a["incident_id"] is None)
    client.patch(f"{API}/alerts/{single['id']}", json={"status": "acknowledged"}, headers=analyst)
    many = {"ids": [single["id"]], "status": "dismissed", "reason": "A test"}
    client.post(f"{API}/alerts/bulk", json=many, headers={**analyst, **scoped})
    client.patch(f"{API}/alerts/{single['id']}", json={"status": "open"}, headers=analyst)
    incident = client.post(  # an incident's life (RSP-06)
        f"{API}/incidents", json={"alert_ids": [single["id"]]}, headers=analyst
    ).json()["id"]
    own = f"{API}/incidents/{incident}"
    client.patch(own, json={"status": "investigating"}, headers=analyst)
    client.post(f"{own}/notes", json={"text": "Called them"}, headers=analyst)
    client.post(f"{own}/evidence", json={"event_ids": single["event_ids"]}, headers=analyst)
    client.patch(  # a detection rule (TEL-05)
        f"{API}/rules/DR-007", json={"enabled": False}, headers={**admin, **scoped}
    )
    project = client.post(  # an application's dependency list (TRM-07)
        f"{API}/supply/projects",
        params={"name": "Shop", "filename": "requirements.txt"},
        content="requests==2.31.0",
        headers={**analyst, **scoped, "Content-Type": "text/plain"},
    ).json()["project"]["id"]
    client.delete(f"{API}/supply/projects/{project}", headers={**admin, **scoped})
    client.post(  # somebody to look at (IDN-13)
        f"{API}/imports",
        params={"import_type": "people"},
        content="reference,name\nC-1,Alice\n",
        headers={**analyst, "Content-Type": "text/csv", "X-Organization": org},
    )
    person = client.get(f"{API}/people-risk", headers={**analyst, **scoped}).json()["items"][0]
    client.patch(
        f"{API}/people-risk/{person['id']}",
        json={"review": "cleared", "note": "Seen on video"},
        headers={**analyst, **scoped},
    )
    client.delete(f"{API}/people-risk", headers={**admin, **scoped})
    client.delete(f"{API}/infrastructure", headers={**admin, **scoped})
    client.delete(
        f"{API}/integrations", params={"confirm": "integrations"}, headers={**admin, **scoped}
    )
    client.delete(f"{API}/hr-roster", params={"confirm": "hr-roster"}, headers={**admin, **scoped})
    client.delete(
        f"{API}/datasets",
        params={"kind": "real", "source": "aws", "confirm": "aws"},
        headers={**admin, **scoped},
    )
    # account security: MFA, password, sessions, logout
    mine = bearer(sign_in(client, "u@example.com"))
    secret = client.post(f"{API}/auth/mfa/setup", headers=mine).json()["secret"]
    client.post(
        f"{API}/auth/mfa/confirm",
        json={"code": code_at(secret, step_of(time.time()))},
        headers=mine,
    )
    assert (
        client.post(
            f"{API}/auth/password",
            json={"current_password": "not my password", "new_password": "x" * 20},
            headers=mine,
        ).status_code
        == 401
    )
    other = sign_in(client, "u@example.com")
    assert other.json().get("mfa_required") is True
    client.post(
        f"{API}/auth/mfa/verify",
        json={
            "challenge_token": other.json()["challenge_token"],
            "code": code_at(secret, step_of(time.time()) + 1),
        },
    )
    plain = bearer(sign_in(client, "analyst@example.com"))
    sessions = client.get(f"{API}/auth/sessions", headers=plain).json()["items"]
    first = bearer(sign_in(client, "analyst@example.com"))
    other_id = next(
        s["id"]
        for s in client.get(f"{API}/auth/sessions", headers=first).json()["items"]
        if not s["current"]
    )
    client.delete(f"{API}/auth/sessions/{other_id}", headers=first)
    assert sessions
    client.post(
        f"{API}/auth/password",
        json={"current_password": GOOD_PASSWORD, "new_password": "a completely new passphrase"},
        headers=first,
    )
    # passkey register & delete (FND-23)
    pk_opts = client.post(f"{API}/auth/passkeys/register/options", headers=first).json()
    pk_priv = ec.generate_private_key(ec.SECP256R1())
    pk_pub_pem = (
        pk_priv.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    pk_client_data = b64url_encode(
        json.dumps(
            {
                "type": "webauthn.create",
                "challenge": pk_opts["challenge"],
                "origin": "http://localhost:5173",
            }
        ).encode("utf-8")
    )
    pk_auth_data = b64url_encode(
        hashlib.sha256(b"localhost").digest() + bytes([0x01]) + struct.pack(">I", 0)
    )
    pk_id = client.post(
        f"{API}/auth/passkeys/register/verify",
        json={
            "name": "Audit Key",
            "credential_id": "cred-audit-1",
            "public_key_pem": pk_pub_pem,
            "algorithm": -7,
            "client_data_json": pk_client_data,
            "authenticator_data": pk_auth_data,
        },
        headers=first,
    ).json()["id"]
    client.delete(f"{API}/auth/passkeys/{pk_id}", headers=first)
    client.post(f"{API}/auth/logout", headers=first)

    written = (
        _written(client, admin) | _response_and_detection(tmp_path) | _backup_actions(tmp_path)
    )
    declared = {action for actions in AUDITED_ROUTES.values() for action in actions}
    assert declared - written == set()
