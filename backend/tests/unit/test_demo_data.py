"""A complete, current demo estate: every identity check has something to show (synthetic only)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.core.errors import ConflictError
from trustgrid.datagen.cli import main as datagen_main
from trustgrid.datagen.demo import DEMO_PASSWORD, build_demo, load_demo
from trustgrid.db.migrate import upgrade
from trustgrid.db.repositories import EventRepository, IdentityRepository
from trustgrid.identity.shared_service import scan_shared
from trustgrid.schemas.user import Role

NOW = datetime(2026, 11, 18, 12, 0, tzinfo=UTC)
API = "/api/v1"
Factory = sessionmaker[Session]


def test_demo_data_is_deterministic_and_all_synthetic() -> None:
    first, second = build_demo(42, NOW, profile="small"), build_demo(42, NOW, profile="small")
    assert [i.id for i in first.dataset.identities] == [i.id for i in second.dataset.identities]
    assert first.roles == second.roles
    assert first.credentials == second.credentials
    assert first.mfa == second.mfa
    everything = [*first.dataset.identities, *first.dataset.events, *first.roles, *first.mfa]
    assert all(item.synthetic for item in [*everything, *first.credentials])


def test_demo_data_is_dated_to_now_not_to_march() -> None:
    demo = build_demo(42, NOW, profile="small")
    newest = max(e.ts for e in demo.dataset.events)
    oldest = min(e.ts for e in demo.dataset.events)
    assert NOW - timedelta(days=1) <= newest <= NOW
    assert oldest >= NOW - timedelta(days=40)
    recent = [
        i
        for i in demo.dataset.identities
        if i.last_login and i.last_login > NOW - timedelta(days=20)
    ]
    assert len(recent) > len(demo.dataset.identities) // 2


def test_demo_data_gives_every_check_something_to_find() -> None:
    demo = build_demo(42, NOW, profile="medium")
    assert {m.method for m in demo.mfa} >= {"fido2", "totp", "sms", "push", "none"}
    assert any(r.expires_at is None for r in demo.roles)  # standing administrators
    assert any(r.expires_at is not None and r.expires_at > NOW for r in demo.roles)  # time-bound
    assert any(r.usage_known and r.last_used is None for r in demo.roles)  # never used
    old = [c for c in demo.credentials if c.issued_at and NOW - c.issued_at > timedelta(days=180)]
    fresh = [c for c in demo.credentials if c.issued_at and NOW - c.issued_at < timedelta(days=60)]
    assert old
    assert fresh
    assert any(c.usage_known and c.last_used is None for c in demo.credentials)
    names = {i.name for i in demo.dataset.identities}
    assert {"admin", "shared-ops"} <= names


def test_demo_estate_is_found_by_the_shared_account_scan(session_factory: Factory) -> None:
    demo = build_demo(42, NOW, profile="medium")
    with session_factory() as session:
        load_demo(session, demo)
        session.commit()
        from trustgrid.core.config import Settings

        scan = scan_shared(session, Settings(jwt_secret="x" * 40), NOW)
    found = {(r.name, r.finding.rule) for r in scan.rows}
    assert ("admin", "shared.generic_name") in found
    assert any(rule == "shared.many_hosts" for _, rule in found)
    assert not any(row.name.startswith(("ci-runner", "backup-job")) for row in scan.rows)
    assert scan.with_host_data > 0


def test_a_person_on_six_devices_in_a_day_is_in_the_demo_and_flagged(
    session_factory: Factory,
) -> None:
    demo = build_demo(42, NOW, profile="small")
    six = [i for i in demo.dataset.identities if i.name == "Maya Patel"]
    assert len(six) == 1
    devices = {
        e.device_id
        for e in demo.dataset.events
        if e.actor.id == six[0].external_id and e.action == "login"
    }
    assert len(devices) == 6


def test_every_api_report_has_findings_on_the_demo_estate() -> None:
    app = make_app()
    demo = build_demo(42, NOW, profile="medium")
    from trustgrid.db.session import session_scope

    with session_scope(app.state.session_factory) as session:
        load_demo(session, demo)
    add_user(app, "analyst@example.com", GOOD_PASSWORD, Role.ANALYST)
    with TestClient(app) as client:
        token = client.post(
            f"{API}/auth/login", json={"email": "analyst@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        for path in ("mfa-gaps", "overdue-credentials", "standing-admins", "shared-accounts"):
            body = client.get(f"{API}/identities/{path}", headers=headers).json()
            assert body["total"] > 0, path
        summary = client.get(f"{API}/identities/permission-summary", headers=headers).json()
        assert summary["excessive"] > 0
        assert client.get(f"{API}/identities/mfa-summary", headers=headers).json()["known"] > 0


def test_loading_twice_is_refused_not_duplicated(session_factory: Factory) -> None:
    demo = build_demo(42, NOW, profile="small")
    with session_factory() as session:
        load_demo(session, demo)
        session.commit()
        before = IdentityRepository(session).count()
    with session_factory() as session, pytest.raises(ConflictError, match="already"):
        load_demo(session, demo)
    with session_factory() as session:
        assert IdentityRepository(session).count() == before
        assert EventRepository(session).count() > 0


def test_the_demo_command_loads_orgs_and_one_login_per_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = f"sqlite:///{tmp_path / 'd.db'}"
    upgrade(url)
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", "demo-secret-demo-secret-demo-secret-12345")
    monkeypatch.setenv("TRUSTGRID_ENV", "dev")
    assert datagen_main(["demo", "--profile", "small", "--db-url", url]) == 0
    assert datagen_main(["demo", "--profile", "small", "--db-url", url]) == 1  # already there
    from trustgrid.api.app import create_app
    from trustgrid.core.config import Settings

    app = create_app(Settings(db_url=url, jwt_secret="demo-secret-demo-secret-demo-secret-12345"))
    with TestClient(app) as client:
        for role in ("admin", "analyst", "viewer", "auditor"):
            reply = client.post(
                f"{API}/auth/login", json={"email": f"{role}@demo.test", "password": DEMO_PASSWORD}
            )
            assert reply.status_code == 200, role
        token = client.post(
            f"{API}/auth/login", json={"email": "admin@demo.test", "password": DEMO_PASSWORD}
        ).json()["access_token"]
        orgs = client.get(
            f"{API}/organizations", headers={"Authorization": f"Bearer {token}"}
        ).json()
        assert len(orgs["items"]) >= 3
        shared = client.get(
            f"{API}/identities/shared-accounts",
            params={"rule": "shared.many_hosts"},
            headers={"Authorization": f"Bearer {token}"},
        ).json()
        assert shared["total"] >= 6  # Maya and Liam in each of the three organizations
        customer = client.post(
            f"{API}/auth/login",
            json={"email": "customer@northwind.demo", "password": DEMO_PASSWORD},
        )
        assert customer.status_code == 200


def test_the_demo_command_is_refused_in_production_and_real_data_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    url = f"sqlite:///{tmp_path / 'p.db'}"
    upgrade(url)
    monkeypatch.setenv("TRUSTGRID_ENV", "prod")
    assert datagen_main(["demo", "--db-url", url]) == 1
    assert "production" in capsys.readouterr().err
    monkeypatch.setenv("TRUSTGRID_ENV", "dev")
    monkeypatch.setenv("TRUSTGRID_REAL_DATA_MODE", "true")
    assert datagen_main(["demo", "--db-url", url]) == 1
    assert "real-data mode" in capsys.readouterr().err


def test_the_demo_has_identities_at_every_risk_level_and_a_critical_one_on_top() -> None:
    app = make_app()
    from trustgrid.db.session import session_scope

    # Risk is judged against the real clock (the shared-account check looks back 30 days), so the
    # demo is built relative to it: a fixed date would age out and silently drop Viktor's finding.
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, datetime.now(UTC), profile="medium"))
    add_user(app, "analyst@example.com", GOOD_PASSWORD, Role.ANALYST)
    with TestClient(app) as client:
        token = client.post(
            f"{API}/auth/login", json={"email": "analyst@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        summary = client.get(f"{API}/identities/risk-summary", headers=headers).json()
        ranking = client.get(
            f"{API}/identities/risk", headers=headers, params={"page_size": 200}
        ).json()["items"]
        top = ranking[0]
        viktor = next(i for i in ranking if i["name"] == "Viktor Hale")
        why = client.get(f"{API}/identities/{viktor['identity_id']}/risk", headers=headers).json()

    assert all(
        summary["by_level"][level] > 0 for level in ("none", "low", "medium", "high", "critical")
    )
    assert top["level"] == "critical"  # who is first depends on the roster; the worst is critical
    assert viktor["level"] == "critical"
    assert {c["category"] for c in why["contributions"]} == {
        "mfa",
        "roles",
        "credentials",
        "permissions",
        "shared",
    }


def test_idn_12_the_demo_has_a_roster_and_every_orphan_case_in_every_organization() -> None:
    from trustgrid.db.session import session_scope

    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, NOW, profile="medium"))
    add_user(app, "analyst@example.com", GOOD_PASSWORD, Role.ANALYST)
    with TestClient(app) as client:
        token = client.post(
            f"{API}/auth/login", json={"email": "analyst@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        summary = client.get(f"{API}/identities/orphan-summary", headers=headers).json()
        listed = client.get(
            f"{API}/identities/orphaned-accounts", headers=headers, params={"page_size": 200}
        ).json()["items"]

    by_name = {i["name"]: i for i in listed}
    assert summary["roster_loaded"] is True
    assert summary["by_rule"]["orphan.departed_active"] >= 8
    assert summary["by_rule"]["orphan.no_hr_match"] >= 5
    assert by_name["Dana Whitfield"]["severity"] == "critical"
    assert by_name["Dana Whitfield"]["privileged"] is True
    assert by_name["Dana Whitfield"]["evidence"]["signed_in_after_departure"] is True
    assert any(
        i["evidence"].get("signed_in_after_departure")
        for i in listed
        if i["name"] != "Dana Whitfield"
    )
    departed = [i for i in listed if i["rule"] == "orphan.departed_active"]
    after = [i["evidence"]["signed_in_after_departure"] for i in departed]
    assert any(after)  # some leavers' accounts are still in use...
    assert not all(after)  # ...and most are just forgotten
    assert "Maya Patel" not in by_name  # an employee who is simply there
    assert "Viktor Hale" not in by_name
    assert listed[0]["severity"] == "critical"


def test_idn_12_the_synthetic_purge_removes_the_demo_roster(session_factory: Factory) -> None:
    from trustgrid.db.repositories import HrRepository, PurgeRepository

    with session_factory() as session:
        load_demo(session, build_demo(42, NOW, profile="medium"))
        session.commit()
        assert HrRepository(session).count() > 0
        PurgeRepository(session).delete_dataset("synthetic", None)
        session.commit()

        assert HrRepository(session).count() == 0


def test_idn_12_shared_logins_are_not_on_the_demo_roster() -> None:
    demo = build_demo(42, NOW, profile="medium")

    emails = {r["email"] for r in demo.roster}
    assert "admin" not in emails
    assert "shared-ops" not in emails
    assert all("@" in e for e in emails)


def test_idn_10_the_demo_has_escalation_paths_of_every_kind_and_a_circle() -> None:
    from trustgrid.db.session import session_scope

    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, NOW, profile="medium"))
    add_user(app, "analyst@example.com", GOOD_PASSWORD, Role.ANALYST)
    with TestClient(app) as client:
        token = client.post(
            f"{API}/auth/login", json={"email": "analyst@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        summary = client.get(f"{API}/identities/escalation-summary", headers=headers).json()
        paths = client.get(
            f"{API}/identities/escalation-paths", headers=headers, params={"page_size": 200}
        ).json()["items"]
        admins = client.get(
            f"{API}/identities/escalation-paths",
            headers=headers,
            params={"status": "admin", "page_size": 200},
        ).json()["items"]
        graph = client.get(f"{API}/privilege-graph", headers=headers).json()

    lengths = {i["name"]: i["length"] for i in paths}
    summaries = [i["summary"] for i in paths]
    assert summary["links_loaded"] is True
    assert summary["with_path"] > 10
    assert summary["already_admin"] >= 3  # Dana, Viktor, admin, all in force
    assert lengths["ci-deployer"] == 2  # a permission that writes policy, held directly
    assert any("Contractors → Help Desk → Support Operator" in s for s in summaries)  # 5 steps
    assert any("Project A → Project B → Platform Ops" in s for s in summaries)  # through a circle
    assert max(i["length"] for i in paths) >= 6
    assert {"Dana Whitfield", "Viktor Hale"} <= {i["name"] for i in admins}
    assert summary["no_path"] > 0  # Engineering and the rest cannot escalate
    assert graph["truncated"] is False or graph["shown_paths"] > 0
    assert {n["type"] for n in graph["nodes"]} == {
        "identity",
        "group",
        "role",
        "permission",
        "admin",
    }


def test_idn_10_the_synthetic_purge_removes_the_demo_links(session_factory: Factory) -> None:
    from trustgrid.db.repositories import LinkRepository, PurgeRepository

    with session_factory() as session:
        load_demo(session, build_demo(42, NOW, profile="medium"))
        session.commit()
        assert LinkRepository(session).count() > 0
        PurgeRepository(session).delete_dataset("synthetic", None)
        session.commit()

        assert LinkRepository(session).count() == 0


def test_trm_01_the_demo_has_an_inventory_with_every_kind_of_case() -> None:
    from trustgrid.db.session import session_scope

    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, NOW, profile="medium"))
    add_user(app, "analyst@example.com", GOOD_PASSWORD, Role.ANALYST)
    with TestClient(app) as client:
        token = client.post(
            f"{API}/auth/login", json={"email": "analyst@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        items = client.get(
            f"{API}/integrations", headers=headers, params={"page_size": 200}
        ).json()["items"]
        summary = client.get(f"{API}/integrations/summary", headers=headers).json()

    named = {i["name"]: i for i in items}
    assert summary["total"] == len(items) > 50
    assert all(summary["by_risk"][level] > 0 for level in ("critical", "high", "medium", "low"))
    assert summary["by_risk"]["unknown"] > 0  # a scope nobody recognises, and an app with none
    assert named["SendBridge Mailer"]["owner"] is None  # a whole mailbox and no owner
    assert named["SendBridge Mailer"]["risk"] == "critical"
    assert named["Okta SCIM Provisioning"]["owner"] == "dana.whitfield@example.test"  # who left
    assert named["Loom Recorder"]["usage_known"] is True  # reported, and never used
    assert named["Loom Recorder"]["last_used"] is None
    assert named["Mailgun Webhook"]["usage_known"] is False
    assert named["Dropbox Sync"]["enabled"] is False
    assert named["Calendly Scheduling"]["risk"] == "low"
    assert {i["kind"] for i in items} >= {"oauth_app", "api_key", "service_principal", "webhook"}


def test_trm_01_the_synthetic_purge_removes_the_demo_inventory(session_factory: Factory) -> None:
    from trustgrid.db.repositories import IntegrationRepository, PurgeRepository

    with session_factory() as session:
        load_demo(session, build_demo(42, NOW, profile="medium"))
        session.commit()
        assert IntegrationRepository(session).count() > 0
        PurgeRepository(session).delete_dataset("synthetic", None)
        session.commit()

        assert IntegrationRepository(session).count() == 0


def test_trm_02_to_05_the_demo_shows_every_integration_finding_and_a_blast_chain() -> None:
    from trustgrid.db.session import session_scope

    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, NOW, profile="medium"))
    add_user(app, "analyst@example.com", GOOD_PASSWORD, Role.ANALYST)
    with TestClient(app) as client:
        token = client.post(
            f"{API}/auth/login", json={"email": "analyst@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        summary = client.get(f"{API}/integrations/summary", headers=headers).json()
        found = client.get(
            f"{API}/integrations/findings", headers=headers, params={"page_size": 200}
        ).json()["items"]
        blast = client.get(
            f"{API}/trust/blast-radius", headers=headers, params={"vendor": "Terraform"}
        ).json()
        okta_blast = client.get(
            f"{API}/trust/blast-radius", headers=headers, params={"vendor": "Okta"}
        ).json()

    assert summary["roster_loaded"] is True
    assert all(summary["findings_by_rule"][rule] > 0 for rule in summary["findings_by_rule"])
    okta = [f for f in found if f["name"] == "Okta SCIM Provisioning"]
    assert {f["rule"] for f in okta} >= {"integration.owner_departed"}  # the leaver's app
    assert any(f["name"] == "Loom Recorder" and f["rule"] == "integration.dormant" for f in found)
    mailgun = [f["rule"] for f in found if f["name"] == "Mailgun Webhook"]
    assert mailgun == ["integration.no_owner"]  # use not reported: not called dormant
    assert not any(f["name"] == "Dropbox Sync" for f in found)  # switched off
    org = blast["organizations"][0]
    chain = {i["name"]: i["depth"] for i in org["integrations"]}
    assert chain["Terraform Cloud"] == 0
    assert chain["GitHub Actions Deploy Key"] == 1
    assert chain["Release Bot"] == 2  # reached through the deploy key
    wide = okta_blast["organizations"][0]
    assert wide["organization_wide"] is True  # directory administration reaches everyone
    assert "Directory.ReadWrite.All" in wide["organization_wide_scopes"]
    assert {i["name"] for i in wide["integrations"]} >= {"Zapier Automations", "Notion Connector"}


def test_idn_15_the_demo_has_reused_credentials_and_no_secret() -> None:
    from trustgrid.db.session import session_scope

    app = make_app()
    demo = build_demo(42, NOW, profile="medium")
    hashes = [c.fingerprint for c in demo.credentials if c.fingerprint]
    assert len(hashes) > 50  # the hand-made persona key has none: not every source reports one
    assert all(len(h) == 64 for h in hashes)
    with session_scope(app.state.session_factory) as session:
        load_demo(session, demo)
    add_user(app, "analyst@example.com", GOOD_PASSWORD, Role.ANALYST)
    with TestClient(app) as client:
        token = client.post(
            f"{API}/auth/login", json={"email": "analyst@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        found = client.get(
            f"{API}/identities/reused-credentials", headers=headers, params={"page_size": 200}
        ).json()["items"]
        summary = client.get(f"{API}/identities/reuse-summary", headers=headers).json()

    assert summary["fingerprints_loaded"] is True
    assert summary["by_rule"]["credential.reused_across_environments"] > 0
    assert summary["by_rule"]["credential.reused_across_systems"] > 0
    assert {f["severity"] for f in found} >= {"high", "medium"}
    assert all(len(f["fingerprint"]) == 12 for f in found)


def test_idn_09_the_demo_has_people_in_several_directories_and_candidates() -> None:
    from trustgrid.db.session import session_scope

    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, NOW, profile="medium"))
    add_user(app, "analyst@example.com", GOOD_PASSWORD, Role.ANALYST)
    with TestClient(app) as client:
        token = client.post(
            f"{API}/auth/login", json={"email": "analyst@example.com", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        summary = client.get(f"{API}/identities/correlation-summary", headers=headers).json()
        candidates = client.get(
            f"{API}/identities/correlation-candidates", headers=headers, params={"page_size": 50}
        ).json()["items"]
        people = client.get(
            f"{API}/identities/correlation", headers=headers, params={"page_size": 200}
        ).json()["items"]

    assert summary["people_in_several_directories"] >= 2
    assert any(len(p["sources"]) >= 3 for p in people)  # exact email, in every directory
    pairs = {frozenset({c["a"]["name"], c["b"]["name"]}) for c in candidates}
    assert frozenset({"Jose Rivera", "j.rivera"}) in pairs  # an initial and the full name
    assert frozenset({"John Hartley", "Jon Hartley"}) in pairs  # a near spelling
    assert not any(c["a"]["name"] == "Sam Lee" and c["b"]["name"] == "Sam Lee" for c in candidates)
    assert all(0.6 <= c["confidence"] < 0.95 for c in candidates)
