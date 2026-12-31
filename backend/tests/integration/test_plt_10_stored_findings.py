"""PLT-10: stored findings and risk scores — exact parity with live calculation & stale/age flow."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from pg_helpers import temporary_pg_database
from trustgrid.datagen.demo import load_everything
from trustgrid.db.migrate import upgrade
from trustgrid.db.snapshot_repository import SnapshotRepository
from trustgrid.db.tenancy import scope_session
from trustgrid.identity.risk_service import RiskService
from trustgrid.identity.snapshot_service import RECOMPUTE_JOB_KIND, recompute_organization_risk
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role
from trustgrid.worker.runner import Worker

API = "/api/v1"


def _login(client: TestClient, email: str) -> dict[str, str]:
    tok = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD}).json()[
        "access_token"
    ]
    return {"Authorization": f"Bearer {tok}"}


def _strip_meta(payload: dict) -> dict:
    return {k: v for k, v in payload.items() if k not in ("computed_at", "age_seconds", "stale")}


def test_plt_10_t01_stored_scores_and_findings_match_fresh_calculation(tmp_path: Path) -> None:
    """PLT-10-T01: Compare stored risk scores and findings with a fresh calculation -> identical."""
    with temporary_pg_database("plt10_t01") as (_name, db_url):
        upgrade(db_url)
        app = make_app(db_url=db_url, data_dir=tmp_path / "data")
        # Load the full 3-organization synthetic demo estate.
        with app.state.session_factory() as session:
            load_everything(session, datetime.now(UTC), seed=42, profile="small", scenario=None)
            session.commit()

        with TestClient(app) as client:
            add_user(app, email="admin@plt10.test", role=Role.ADMIN)
            admin = _login(client, "admin@plt10.test")
            orgs = client.get(f"{API}/organizations", headers=admin).json()["items"]
            org_id = next(o["id"] for o in orgs if o["id"] != DEFAULT_ORGANIZATION_ID)
            headers = {**admin, "X-Organization": org_id}

            # 1. Capture fresh live calculation BEFORE any snapshot exists.
            fresh_summary = client.get(f"{API}/identities/risk-summary", headers=headers).json()
            fresh_ranking = client.get(
                f"{API}/identities/risk", params={"page_size": 200}, headers=headers
            ).json()
            assert fresh_summary["identities"] > 0
            assert fresh_ranking["total"] > 0
            sample_ids = [item["identity_id"] for item in fresh_ranking["items"][:10]]
            fresh_reports = {
                iid: client.get(f"{API}/identities/{iid}/risk", headers=headers).json()
                for iid in sample_ids
            }

            # 2. Enqueue and run background recomputation via the PLT-09 worker.
            queued = client.post(f"{API}/jobs/recompute-risk", headers=headers)
            assert queued.status_code == 202, queued.text
            worker = Worker(app.state.session_factory, app.state.settings, worker_id="plt10-w1")
            done = worker.run_once()
            assert done is not None
            assert done.kind == RECOMPUTE_JOB_KIND
            assert done.status == "done"

            # 3. Verify API reads come from stored snapshots (never calling RiskService.assess!)
            #    and are 100% identical to the fresh calculation.
            with patch.object(
                RiskService,
                "assess",
                side_effect=AssertionError("Should serve from stored snapshot"),
            ):
                stored_summary = client.get(
                    f"{API}/identities/risk-summary", headers=headers
                ).json()
                stored_ranking = client.get(
                    f"{API}/identities/risk", params={"page_size": 200}, headers=headers
                ).json()
                stored_reports = {
                    iid: client.get(f"{API}/identities/{iid}/risk", headers=headers).json()
                    for iid in sample_ids
                }

            assert _strip_meta(stored_summary) == _strip_meta(fresh_summary)
            assert _strip_meta(stored_ranking) == _strip_meta(fresh_ranking)
            for iid in sample_ids:
                assert _strip_meta(stored_reports[iid]) == _strip_meta(fresh_reports[iid])
            assert stored_summary["stale"] is False
            assert stored_summary["computed_at"] is not None
            assert stored_summary["age_seconds"] >= 0


def test_plt_10_t02_import_marks_stale_shows_age_and_recalculates(tmp_path: Path) -> None:
    """PLT-10-T02: Import new data changing a risk score -> age shown until worker recalculates."""
    db_url = f"sqlite:///{tmp_path / 'plt10_t02.db'}"
    upgrade(db_url)
    app = make_app(db_url=db_url, data_dir=tmp_path / "data")

    with TestClient(app) as client:
        add_user(app, email="admin@plt10.test", role=Role.ADMIN)
        admin = _login(client, "admin@plt10.test")
        org_id = client.post(
            f"{API}/organizations", json={"name": "Snapshot Corp"}, headers=admin
        ).json()["id"]
        headers = {**admin, "X-Organization": org_id}

        # Import one clean identity with strong MFA.
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        identities_csv = (
            "source,external_id,name,identity_class,enabled,last_login\n"
            f"okta,alice,Alice Clean,human,true,{now_iso}\n"
        )
        assert (
            client.post(
                f"{API}/imports",
                params={"import_type": "identities"},
                content=identities_csv,
                headers={**headers, "Content-Type": "text/csv"},
            ).status_code
            == 202
        )
        mfa_csv = "source,external_id,method,active\nokta,alice,fido2,true\n"
        assert (
            client.post(
                f"{API}/imports",
                params={"import_type": "mfa"},
                content=mfa_csv,
                headers={**headers, "Content-Type": "text/csv"},
            ).status_code
            == 202
        )
        alice_id = client.get(f"{API}/identities", headers=headers).json()["items"][0]["id"]

        # Store initial snapshot timestamped 120 seconds ago so age_seconds is clearly measurable.
        old_time = datetime.now(UTC) - timedelta(seconds=120)
        with app.state.session_factory() as session:
            recompute_organization_risk(session, app.state.settings, org_id, now=old_time)
            session.commit()

        before = client.get(f"{API}/identities/{alice_id}/risk", headers=headers).json()
        assert before["score"] == 0
        assert before["stale"] is False
        assert before["age_seconds"] >= 115

        # Import a dangerous wildcard permission for Alice -> changes her risk score!
        perms_csv = "source,external_id,permission\nokta,alice,*:*\n"
        assert (
            client.post(
                f"{API}/imports",
                params={"import_type": "permissions"},
                content=perms_csv,
                headers={**headers, "Content-Type": "text/csv"},
            ).status_code
            == 202
        )

        # BEFORE worker runs: stored score is still served, marked stale=True, and age is shown!
        during_summary = client.get(f"{API}/identities/risk-summary", headers=headers).json()
        during_alice = client.get(f"{API}/identities/{alice_id}/risk", headers=headers).json()
        assert during_summary["stale"] is True
        assert during_summary["age_seconds"] >= 115
        assert during_summary["computed_at"] is not None
        assert during_alice["stale"] is True
        assert during_alice["age_seconds"] >= 115
        assert during_alice["score"] == 0  # old snapshot until recalculated

        # Verify a background recompute job was automatically enqueued.
        jobs = client.get(
            f"{API}/jobs", params={"kind": RECOMPUTE_JOB_KIND, "status": "queued"}, headers=headers
        ).json()
        assert jobs["total"] == 1

        # Run worker to process the queued recompute_findings job.
        worker = Worker(app.state.session_factory, app.state.settings, worker_id="plt10-w2")
        ran = worker.run_once()
        assert ran is not None
        assert ran.status == "done"

        # AFTER worker runs: updated score is stored, stale=False, age is fresh!
        after_summary = client.get(f"{API}/identities/risk-summary", headers=headers).json()
        after_alice = client.get(f"{API}/identities/{alice_id}/risk", headers=headers).json()
        assert after_summary["stale"] is False
        assert after_summary["age_seconds"] < 15
        assert after_alice["stale"] is False
        assert after_alice["age_seconds"] < 15
        assert after_alice["score"] > 0
        assert any(c["category"] == "permissions" for c in after_alice["contributions"])
        assert after_summary["score"] == after_alice["score"]

        # Verify snapshot row itself is persisted and not stale.
        with app.state.session_factory() as session:
            scope_session(session, org_id)
            stored_row = SnapshotRepository(session).get_identity_snapshot(alice_id)
            assert stored_row is not None
            assert stored_row.stale is False
            assert stored_row.score == after_alice["score"]
