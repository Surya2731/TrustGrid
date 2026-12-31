"""FND-25: Audit log SIEM export (HMAC webhooks, CEF/JSON, cursor checkpoint, isolation, PG RLS)."""

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from helpers import GOOD_PASSWORD, add_user, make_app
from pg_helpers import pg_available, temporary_pg_database
from trustgrid.audit.export import AUDIT_EXPORT_JOB_KIND, sign_payload
from trustgrid.db.job_repository import JobRepository
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import AuditExportTargetRecord, OrganizationRecord
from trustgrid.db.rls import ALL_ORGANIZATIONS, RLS_SETTING
from trustgrid.db.session import create_db_engine
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.user import Role
from trustgrid.worker.runner import Worker

API = "/api/v1"


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_fnd_25_t01_webhook_hmac_signature_json_and_cef_export(tmp_path: Path) -> None:
    """FND-25-T01: Signed webhook delivers JSON & CEF batches with valid HMAC-SHA256 signature."""
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'siem.db'}",
        data_dir=tmp_path / "data",
        allow_external_calls=True,
    )
    delivered: list[tuple[str, bytes, dict[str, str]]] = []

    def fake_post(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, str]:
        delivered.append((url, body, headers))
        return 200, "ok"

    app.state.audit_export_http_post = fake_post

    with TestClient(app) as client:
        add_user(app, email="admin@siem.test", role=Role.ADMIN)
        admin = _login(client, "admin@siem.test")
        org = client.post(f"{API}/organizations", json={"name": "SiemCo"}, headers=admin).json()[
            "id"
        ]
        scoped = {**admin, "X-Organization": org}

        secret = "whsec_super_secret_signing_key_12345"
        created = client.post(
            f"{API}/audit/exports",
            json={
                "name": "Splunk HEC",
                "kind": "webhook",
                "url": "https://siem.corp.test/ingest",
                "signing_secret": secret,
                "format": "json",
            },
            headers=scoped,
        )
        assert created.status_code == 201, created.text
        target = created.json()
        assert target["has_signing_key"] is True
        assert secret not in created.text  # signing secret is never returned

        # Verify signing secret is encrypted in the database.
        with app.state.session_factory() as session:
            scope_session(session, None)
            row = session.get(AuditExportTargetRecord, target["id"])
            assert row is not None
            assert row.secret_sealed is not None
            assert secret not in row.secret_sealed

        # Trigger delivery -> JSON batch arrives with verified HMAC signature & hash chain entries.
        run1 = client.post(f"{API}/audit/exports/{target['id']}/run", headers=scoped)
        assert run1.status_code == 200, run1.text
        res1 = run1.json()
        assert res1["status"] == "delivered"
        assert res1["exported"] >= 2
        assert len(delivered) == 1

        url, body, headers = delivered[0]
        assert url == "https://siem.corp.test/ingest"
        assert headers["X-TrustGrid-Signature"] == sign_payload(body, secret)
        assert headers["X-TrustGrid-Organization"] == org
        parsed = json.loads(body.decode("utf-8"))
        assert parsed["organization_id"] == org
        assert all(e["organization_id"] == org and len(e["hash"]) == 64 for e in parsed["entries"])

        # Switch target to CEF format and trigger another org action -> valid CEF:0 lines delivered.
        client.patch(
            f"{API}/audit/exports/{target['id']}",
            json={"format": "cef"},
            headers=scoped,
        )
        run2 = client.post(f"{API}/audit/exports/{target['id']}/run", headers=scoped)
        assert run2.status_code == 200
        assert run2.json()["status"] == "delivered"
        cef_body = delivered[-1][1].decode("utf-8").strip().splitlines()
        assert cef_body
        assert all(line.startswith("CEF:0|TRUSTGRID|Platform|1.0|") for line in cef_body)


def test_fnd_25_t02_cursor_checkpoint_and_lossless_retry_on_failure(tmp_path: Path) -> None:
    """FND-25-T02: Failed delivery preserves last_seq so retry delivers without loss/duplicates."""
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'retry.db'}",
        data_dir=tmp_path / "data",
        allow_external_calls=True,
    )
    should_fail = {"flag": True}
    received_seqs: list[int] = []

    def flaky_post(_url: str, body: bytes, _headers: dict[str, str]) -> tuple[int, str]:
        if should_fail["flag"]:
            return 503, "siem unavailable"
        data = json.loads(body.decode("utf-8"))
        received_seqs.extend(int(e["seq"]) for e in data["entries"])
        return 202, "accepted"

    app.state.audit_export_http_post = flaky_post

    with TestClient(app) as client:
        add_user(app, email="admin@retry.test", role=Role.ADMIN)
        admin = _login(client, "admin@retry.test")
        org = client.post(f"{API}/organizations", json={"name": "RetryCo"}, headers=admin).json()[
            "id"
        ]
        scoped = {**admin, "X-Organization": org}

        tid = client.post(
            f"{API}/audit/exports",
            json={"name": "Flaky", "kind": "webhook", "url": "https://siem.retry.test/hook"},
            headers=scoped,
        ).json()["id"]

        # First attempt fails with 503 -> cursor MUST stay at 0 and error is recorded.
        r_fail = client.post(f"{API}/audit/exports/{tid}/run", headers=scoped).json()
        assert r_fail["status"] == "failed"
        assert r_fail["exported"] == 0
        assert r_fail["last_seq"] == 0
        assert "503" in (r_fail["error"] or "")

        # SIEM recovers -> retry delivers from seq 0 with zero entries lost.
        should_fail["flag"] = False
        r_ok = client.post(f"{API}/audit/exports/{tid}/run", headers=scoped).json()
        assert r_ok["status"] == "delivered"
        assert r_ok["exported"] >= 2
        assert r_ok["last_seq"] == max(received_seqs)
        assert len(received_seqs) == len(set(received_seqs))  # zero duplicates


def test_fnd_25_t03_tenant_isolation_jsonl_file_and_pull_stream(tmp_path: Path) -> None:
    """FND-25-T03: Org A export never leaks Org B audit entries; pull stream & file export work."""
    data_dir = tmp_path / "data"
    app = make_app(db_url=f"sqlite:///{tmp_path / 'iso.db'}", data_dir=data_dir)
    with TestClient(app) as client:
        add_user(app, email="admin@iso.test", role=Role.ADMIN)
        admin = _login(client, "admin@iso.test")
        org_a = client.post(f"{API}/organizations", json={"name": "OrgA"}, headers=admin).json()[
            "id"
        ]
        org_b = client.post(f"{API}/organizations", json={"name": "OrgB"}, headers=admin).json()[
            "id"
        ]
        # Write extra audit event specifically for OrgB.
        client.patch(f"{API}/organizations/{org_b}", json={"name": "OrgB Renamed"}, headers=admin)

        # Path traversal filename is refused.
        bad_file = client.post(
            f"{API}/audit/exports",
            json={"name": "Traversal", "kind": "jsonl_file", "url": "../escape.jsonl"},
            headers={**admin, "X-Organization": org_a},
        )
        assert bad_file.status_code == 422

        # Valid jsonl_file target for OrgA.
        tid = client.post(
            f"{API}/audit/exports",
            json={"name": "LocalDrop", "kind": "jsonl_file", "url": "org-a.jsonl"},
            headers={**admin, "X-Organization": org_a},
        ).json()["id"]
        run = client.post(
            f"{API}/audit/exports/{tid}/run",
            headers={**admin, "X-Organization": org_a},
        ).json()
        assert run["status"] == "delivered"

        out_file = data_dir / "audit-exports" / org_a / "org-a.jsonl"
        assert out_file.is_file()
        assert (out_file.stat().st_mode & 0o777) == 0o600
        rows = [json.loads(line) for line in out_file.read_text(encoding="utf-8").splitlines()]
        assert rows
        assert all(r["organization_id"] == org_a for r in rows)
        assert all(r["organization_id"] != org_b for r in rows)

        # Pull streaming endpoint (NDJSON & CEF) with incremental cursor.
        s1 = client.get(
            f"{API}/audit/exports/stream",
            params={"since_seq": 0, "format": "json"},
            headers={**admin, "X-Organization": org_a},
        )
        assert s1.status_code == 200
        last_seq = int(s1.headers["X-TrustGrid-Last-Seq"])
        assert last_seq > 0
        pulled = [json.loads(line) for line in s1.text.strip().splitlines()]
        assert all(r["organization_id"] == org_a for r in pulled)

        # Polling again from last_seq returns 0 new entries.
        s2 = client.get(
            f"{API}/audit/exports/stream",
            params={"since_seq": last_seq, "format": "cef"},
            headers={**admin, "X-Organization": org_a},
        )
        assert s2.status_code == 200
        assert int(s2.headers["X-TrustGrid-Exported-Count"]) == 0


def test_fnd_25_t04_external_calls_gate_and_worker_job(tmp_path: Path) -> None:
    """FND-25-T04: Webhook refuses when allow_external_calls=False; worker runs jsonl_file job."""
    data_dir = tmp_path / "data"
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'gate.db'}",
        data_dir=data_dir,
        allow_external_calls=False,
    )
    with TestClient(app) as client:
        add_user(app, email="admin@gate.test", role=Role.ADMIN)
        admin = _login(client, "admin@gate.test")
        org = client.post(f"{API}/organizations", json={"name": "GateCo"}, headers=admin).json()[
            "id"
        ]
        scoped = {**admin, "X-Organization": org}

        hook_id = client.post(
            f"{API}/audit/exports",
            json={"name": "BlockedHook", "kind": "webhook", "url": "https://siem.example/hook"},
            headers=scoped,
        ).json()["id"]
        blocked = client.post(f"{API}/audit/exports/{hook_id}/run", headers=scoped)
        assert blocked.status_code == 403

        file_id = client.post(
            f"{API}/audit/exports",
            json={"name": "WorkerDrop", "kind": "jsonl_file", "url": "worker.cef", "format": "cef"},
            headers=scoped,
        ).json()["id"]

    # Enqueue and run via out-of-process Worker.
    with app.state.session_factory() as session:
        scope_session(session, org)
        JobRepository(session).enqueue(
            AUDIT_EXPORT_JOB_KIND,
            {"target_id": file_id},
            idempotency_key="exp-1",
        )
        session.commit()
    done = Worker(app.state.session_factory, app.state.settings).run_once()
    assert done is not None
    assert done.status == "done"
    assert done.result is not None
    assert done.result["status"] == "delivered"
    cef_file = data_dir / "audit-exports" / org / "worker.cef"
    assert cef_file.is_file()
    assert "CEF:0|TRUSTGRID|Platform|1.0|" in cef_file.read_text(encoding="utf-8")


@pytest.mark.skipif(not pg_available(), reason="PostgreSQL is not reachable")
def test_fnd_25_t05_postgresql_rls_isolates_audit_export_targets() -> None:
    """FND-25-T05: PostgreSQL RLS prevents one tenant from reading another's SIEM targets."""
    with temporary_pg_database() as (_name, pg_url):
        upgrade(pg_url)
        engine = create_db_engine(pg_url)
        role_name = f"tg_exp_rls_{uuid4().hex[:8]}"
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
                    AuditExportTargetRecord.__table__.insert(),
                    [
                        {
                            "id": "t-a",
                            "organization_id": "org-a",
                            "name": "SIEM A",
                            "kind": "webhook",
                            "url": "https://a.example/hook",
                            "secret_sealed": None,
                            "format": "json",
                            "enabled": True,
                            "last_seq": 0,
                            "last_exported_at": None,
                            "last_error": None,
                            "created_by": "a@example",
                            "created_at": now,
                            "updated_at": now,
                        },
                        {
                            "id": "t-b",
                            "organization_id": "org-b",
                            "name": "SIEM B",
                            "kind": "webhook",
                            "url": "https://b.example/hook",
                            "secret_sealed": None,
                            "format": "json",
                            "enabled": True,
                            "last_seq": 0,
                            "last_exported_at": None,
                            "last_error": None,
                            "created_by": "b@example",
                            "created_at": now,
                            "updated_at": now,
                        },
                    ],
                )
                conn.execute(text(f"CREATE ROLE {role_name} NOBYPASSRLS"))
                conn.execute(text(f"GRANT SELECT ON audit_export_targets TO {role_name}"))
            try:
                with engine.begin() as conn:
                    conn.execute(text(f"SET LOCAL ROLE {role_name}"))
                    conn.execute(text(f"SELECT set_config('{RLS_SETTING}', 'org-a', true)"))
                    visible = conn.scalars(select(AuditExportTargetRecord.id)).all()
                    assert visible == ["t-a"]
            finally:
                with engine.begin() as conn:
                    conn.execute(text(f"REVOKE ALL ON audit_export_targets FROM {role_name}"))
                    conn.execute(text(f"DROP ROLE IF EXISTS {role_name}"))
        finally:
            engine.dispose()
