"""PLT-12: Prometheus /metrics, W3C/OTLP tracing, cardinality safety, and self-health alerts."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.core.errors import ExternalCallsDisabledError
from trustgrid.db.models import BackgroundJobRecord, BackupRunRecord, CollectorRecord
from trustgrid.db.tenancy import scope_session
from trustgrid.monitoring.metrics import PROMETHEUS_CONTENT_TYPE
from trustgrid.monitoring.tracing import SpanRecorder, parse_traceparent
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"
_TP_RE = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_plt_12_t01_prometheus_metrics_auth_and_cardinality_safety(tmp_path: Path) -> None:
    """PLT-12-T01: /metrics enforces auth, emits Prometheus v0.0.4, and caps route cardinality."""
    scrape_secret = "prom-scrape-token-super-secret-01"
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'mon.db'}",
        metrics_token=scrape_secret,
    )
    with TestClient(app) as client:
        add_user(app, email="admin@mon.test", role=Role.ADMIN)
        add_user(app, email="analyst@mon.test", role=Role.ANALYST)
        admin = _login(client, "admin@mon.test")
        analyst = _login(client, "analyst@mon.test")

        # 1. Auth protection: unauthenticated -> 401, wrong token -> 401, analyst -> 403.
        assert client.get(f"{API}/metrics").status_code == 401
        assert (
            client.get(f"{API}/metrics", headers={"Authorization": "Bearer wrong-tok"}).status_code
            == 401
        )
        assert client.get(f"{API}/metrics", headers=analyst).status_code == 403

        # 2. Generate 15 random 404 probe URLs + real health requests -> cardinality stays bounded.
        for i in range(15):
            assert client.get(f"{API}/nonexistent-probe-{i}").status_code == 404
        assert client.get(f"{API}/health").status_code == 200

        # 3. Scrape with dedicated Prometheus bearer token AND with admin JWT.
        r_prom = client.get(f"{API}/metrics", headers={"Authorization": f"Bearer {scrape_secret}"})
        assert r_prom.status_code == 200
        assert r_prom.headers["content-type"] == PROMETHEUS_CONTENT_TYPE
        assert client.get(f"{API}/metrics", headers=admin).status_code == 200

        text_out = r_prom.text
        assert "# TYPE trustgrid_http_requests_total counter" in text_out
        assert "# TYPE trustgrid_http_request_duration_seconds histogram" in text_out
        assert "trustgrid_db_up 1" in text_out
        assert 'route="/api/v1/health"' in text_out
        assert 'route="unmatched"' in text_out
        # Raw probe paths MUST NOT appear in Prometheus labels!
        assert "nonexistent-probe-" not in text_out


def test_plt_12_t02_w3c_traceparent_propagation_and_otlp_export(tmp_path: Path) -> None:
    """PLT-12-T02: W3C traceparent propagates end-to-end; OTLP exporter gates external calls."""
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'tr.db'}",
        otel_exporter_url="https://otel.corp.test:4318",
        allow_external_calls=False,
    )
    with TestClient(app) as client:
        # Without traceparent -> server generates a valid W3C traceparent header.
        r1 = client.get(f"{API}/health")
        tp1 = r1.headers.get("traceparent", "")
        assert _TP_RE.fullmatch(tp1) is not None

        # With incoming traceparent -> preserves trace_id and creates a fresh child span_id.
        incoming_trace = "0af7651916cd43dd8448eb211c80319c"
        incoming_parent = "b7ad6b7169203331"
        r2 = client.get(
            f"{API}/health",
            headers={"traceparent": f"00-{incoming_trace}-{incoming_parent}-01"},
        )
        tp2 = r2.headers.get("traceparent", "")
        t_id, s_id, flags = parse_traceparent(tp2)
        assert t_id == incoming_trace
        assert s_id != incoming_parent
        assert flags == "01"

        spans = app.state.tracer.recent(limit=10)
        matched = [sp for sp in spans if sp.trace_id == incoming_trace]
        assert len(matched) == 1
        assert matched[0].parent_span_id == incoming_parent
        assert matched[0].attributes["http.route"] == "/api/v1/health"

    # OTLP export refuses when allow_external_calls=False.
    with pytest.raises(ExternalCallsDisabledError):
        app.state.tracer.export_otlp()

    # With allow_external_calls=True, OTLP export posts valid OTLP/JSON payload.
    app_ok = make_app(
        db_url=f"sqlite:///{tmp_path / 'tr2.db'}",
        otel_exporter_url="https://otel.corp.test:4318",
        allow_external_calls=True,
    )
    sent: list[tuple[str, bytes]] = []

    def fake_otlp(url: str, body: bytes, _headers: dict[str, str]) -> int:
        sent.append((url, body))
        return 200

    app_ok.state.tracer = SpanRecorder(app_ok.state.settings, otlp_post=fake_otlp)
    for sp in spans:
        app_ok.state.tracer.record(sp)
    exported = app_ok.state.tracer.export_otlp()
    assert exported == len(spans)
    assert sent[0][0] == "https://otel.corp.test:4318/v1/traces"
    otlp_doc = json.loads(sent[0][1].decode("utf-8"))
    assert otlp_doc["resourceSpans"][0]["scopeSpans"][0]["spans"]


def test_plt_12_t03_self_health_alerts_detect_failures_and_backup_issues(tmp_path: Path) -> None:
    """PLT-12-T03: Self-health endpoint fires alerts on failed/stalled jobs, backups, collectors."""
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'hlth.db'}",
        backup_schedule_hours=24,
    )
    with TestClient(app) as client:
        add_user(app, email="admin@hlth.test", role=Role.ADMIN)
        add_user(app, email="analyst@hlth.test", role=Role.ANALYST)
        admin = _login(client, "admin@hlth.test")
        analyst = _login(client, "analyst@hlth.test")

        # Analyst cannot read platform monitoring alerts.
        assert client.get(f"{API}/monitoring/alerts", headers=analyst).status_code == 403

        # Seed failed/stalled jobs, failed backup restore, and a failing collector.
        now = datetime.now(UTC)
        with app.state.session_factory() as session:
            scope_session(session, DEFAULT_ORGANIZATION_ID)
            session.add(
                BackgroundJobRecord(
                    id="job-fail-1",
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    kind="detect",
                    status="failed",
                    idempotency_key="f1",
                    payload={},
                    result=None,
                    error="boom",
                    worker_id="w1",
                    lease_until=None,
                    attempts=3,
                    max_attempts=3,
                    created_at=now - timedelta(minutes=5),
                    started_at=now - timedelta(minutes=5),
                    finished_at=now - timedelta(minutes=4),
                    updated_at=now - timedelta(minutes=4),
                )
            )
            session.add(
                BackgroundJobRecord(
                    id="job-stall-1",
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    kind="event_ingest",
                    status="queued",
                    idempotency_key="s1",
                    payload={},
                    result=None,
                    error=None,
                    worker_id=None,
                    lease_until=None,
                    attempts=0,
                    max_attempts=3,
                    created_at=now - timedelta(minutes=30),
                    started_at=None,
                    finished_at=None,
                    updated_at=now - timedelta(minutes=30),
                )
            )
            session.add(
                BackupRunRecord(
                    id="bkp-bad-1",
                    archive_path=str(tmp_path / "bad.tgbackup.enc"),
                    encrypted=True,
                    key_version=1,
                    size_bytes=1234,
                    sha256="a" * 64,
                    dialect="sqlite",
                    alembic_revision="head",
                    row_counts={},
                    total_rows=10,
                    status="ok",
                    error=None,
                    restore_tested=True,
                    restore_tested_at=now,
                    restore_status="failed",
                    restore_error="checksum mismatch",
                    created_by="admin@hlth.test",
                    created_at=now - timedelta(minutes=2),
                )
            )
            session.add(
                CollectorRecord(
                    id="col-bad-1",
                    organization_id=DEFAULT_ORGANIZATION_ID,
                    name="Failing Okta",
                    pack_id="okta",
                    source_id="okta-bad",
                    transport="api",
                    enabled=True,
                    interval_minutes=15,
                    time_zone="UTC",
                    settings={},
                    credential_sealed=None,
                    checkpoint=None,
                    next_run_at=now,
                    lease_until=None,
                    last_run_at=now,
                    last_success_at=None,
                    last_event_at=None,
                    lag_minutes=None,
                    failures=5,
                    last_status="failed",
                    last_error="timeout",
                    synthetic=False,
                    created_at=now,
                    updated_at=now,
                )
            )
            session.commit()

        r = client.get(f"{API}/monitoring/alerts", headers=admin)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "critical"
        assert body["db_up"] is True
        assert body["collectors_failing"] == 1
        assert body["last_backup_restore_ok"] is False
        codes = {a["code"] for a in body["alerts"]}
        assert {
            "failed_background_jobs",
            "stalled_background_jobs",
            "backup_restore_failed",
            "collectors_failing",
        } <= codes

        # Prometheus metrics reflect the same live operational gauges.
        metrics_text = client.get(f"{API}/metrics", headers=admin).text
        assert 'trustgrid_jobs_total{kind="detect",status="failed"} 1' in metrics_text
        assert "trustgrid_collectors_failing 1" in metrics_text
        assert "trustgrid_last_backup_restore_ok 0" in metrics_text
        assert 'trustgrid_health_alerts_active{severity="critical"} 1' in metrics_text


def test_plt_12_t04_prometheus_alert_rules_yaml_is_valid() -> None:
    """PLT-12-T04: Shipped deploy/prometheus-alerts.yaml parses cleanly and names real metrics."""
    rules_path = Path(__file__).resolve().parents[3] / "deploy" / "prometheus-alerts.yaml"
    assert rules_path.is_file()
    doc = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
    rules = doc["groups"][0]["rules"]
    names = {r["alert"] for r in rules}
    assert {
        "TrustGridDatabaseDown",
        "TrustGridHighErrorRate",
        "TrustGridFailedJobs",
        "TrustGridBackupOverdue",
        "TrustGridBackupRestoreFailed",
    } <= names
