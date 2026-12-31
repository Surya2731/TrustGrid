"""TEL-18: ClickHouse high-volume event store with DB-enforced per-tenant ROW POLICY isolation."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
import yaml
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app, make_settings
from trustgrid.core.errors import ConfigError, ExternalCallsDisabledError
from trustgrid.db.clickhouse import (
    CH_ORG_SETTING,
    ClickHouseEventStore,
    TenantScopeRequiredError,
    events_table_ddl,
    row_policy_ddl,
)
from trustgrid.schemas.event import Actor, ActorType, Event, Outcome, SourceType, Surface
from trustgrid.schemas.user import Role

API = "/api/v1"


class FakeClickHouseServer:
    """Simulates ClickHouse HTTP interface with strict ROW POLICY on SQL_trustgrid_org."""

    def __init__(self) -> None:
        self.rows: dict[tuple[str, str], dict[str, object]] = {}
        self.ddl_executed: list[str] = []
        self.requests: list[tuple[str, dict[str, list[str]], bytes]] = []

    def handle(
        self, method: str, url: str, body: bytes, headers: dict[str, str]
    ) -> tuple[int, bytes]:
        _ = (method, headers)
        qs = parse_qs(urlparse(url).query)
        org_setting = (qs.get(CH_ORG_SETTING) or [""])[0]
        sql = (qs.get("query") or [body.decode("utf-8")])[0].strip()
        self.requests.append((sql, qs, body))

        if sql == "SELECT 1":
            return 200, b"1\n"
        if sql.startswith(("CREATE DATABASE", "CREATE TABLE", "CREATE ROW POLICY")):
            self.ddl_executed.append(sql)
            return 200, b""
        if sql.startswith("INSERT INTO"):
            for line in body.decode("utf-8").splitlines():
                if not line.strip():
                    continue
                doc = json.loads(line)
                # ReplacingMergeTree deduplicates by (organization_id, id).
                self.rows[(str(doc["organization_id"]), str(doc["id"]))] = doc
            return 200, b""
        if sql.startswith("ALTER TABLE") and "DELETE" in sql:
            target_org = (qs.get("param_org_id") or [""])[0]
            cutoff_str = (qs.get("param_cutoff") or [None])[0]
            source_id = (qs.get("param_source_id") or [None])[0]
            for key in list(self.rows.keys()):
                row = self.rows[key]
                if row["organization_id"] != target_org:
                    continue
                if (cutoff_str is not None and str(row["ts"]) < cutoff_str) or (
                    source_id is not None and row["source_id"] == source_id
                ):
                    del self.rows[key]
            return 200, b""

        # Enforce ClickHouse ROW POLICY: unset/empty SQL_trustgrid_org sees ZERO rows!
        visible = [
            row
            for row in self.rows.values()
            if org_setting == "__all__" or (org_setting and row["organization_id"] == org_setting)
        ]
        # Apply typed query parameters (param_*).
        if "param_org_id" in qs:
            visible = [r for r in visible if r["organization_id"] == qs["param_org_id"][0]]
        if "param_source_id" in qs:
            visible = [r for r in visible if r["source_id"] == qs["param_source_id"][0]]
        if "param_actor_id" in qs:
            visible = [r for r in visible if r["actor_id"] == qs["param_actor_id"][0]]
        if "param_action" in qs:
            visible = [r for r in visible if r["action"] == qs["param_action"][0]]
        if "param_since" in qs:
            visible = [r for r in visible if str(r["ts"]) >= qs["param_since"][0]]
        if "param_until" in qs:
            visible = [r for r in visible if str(r["ts"]) <= qs["param_until"][0]]

        if sql.startswith("SELECT count()"):
            return 200, f"{len(visible)}\n".encode()

        visible.sort(key=lambda r: str(r["ts"]), reverse=True)
        offset = int((qs.get("param_offset") or ["0"])[0])
        limit = int((qs.get("param_limit") or ["100"])[0])
        page = visible[offset : offset + limit]
        return 200, ("\n".join(json.dumps(r) for r in page) + ("\n" if page else "")).encode()


def _sample_event(
    ev_id: str, ts: datetime, *, actor_id: str = "u1", source_id: str = "okta"
) -> Event:
    return Event(
        id=ev_id,
        ts=ts,
        source_type=SourceType.IDP,
        source_id=source_id,
        surface=Surface.IDENTITY,
        actor=Actor(id=actor_id, type=ActorType.HUMAN, name="Alice"),
        action="user_login",
        outcome=Outcome.SUCCESS,
        src_ip="198.51.100.1",
        attributes={"k": "v"},
        synthetic=False,
    )


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_tel_18_t01_schema_ddl_row_policy_and_identifier_guard() -> None:
    """TEL-18-T01: DDL creates ReplacingMergeTree + ROW POLICY and rejects invalid identifiers."""
    ddl = events_table_ddl("trustgrid")
    assert "ENGINE = ReplacingMergeTree(ingested_at)" in ddl
    assert "PARTITION BY toYYYYMM(ts)" in ddl
    assert "ORDER BY (organization_id, ts, id)" in ddl

    rp = row_policy_ddl("trustgrid", "trustgrid_app")
    assert "CREATE ROW POLICY OR REPLACE trustgrid_tenant_isolation ON trustgrid.events" in rp
    assert f"getSetting('{CH_ORG_SETTING}')" in rp
    assert "TO trustgrid_app" in rp

    with pytest.raises(ConfigError):
        events_table_ddl("trustgrid; DROP TABLE events")
    with pytest.raises(ConfigError):
        row_policy_ddl("trustgrid", "role; --")


def test_tel_18_t02_db_enforced_tenant_isolation_typed_params_and_fail_closed() -> None:
    """TEL-18-T02: ClickHouse store isolates tenants via SQL_trustgrid_org & typed params."""
    fake = FakeClickHouseServer()
    settings = make_settings(
        event_store="clickhouse",
        clickhouse_url="http://clickhouse.internal:8123",
        clickhouse_database="trustgrid",
        allow_external_calls=True,
    )
    store = ClickHouseEventStore(settings, http_call=fake.handle)
    store.ensure_schema(apply_row_policy=True)
    assert len(fake.ddl_executed) == 3
    assert store.ping() is True

    now = datetime.now(UTC)
    store.insert_events("org-a", [_sample_event("e-a1", now, actor_id="alice")])
    store.insert_events("org-b", [_sample_event("e-b1", now, actor_id="bob")])

    # Org A sees ONLY Org A events, and SQL_trustgrid_org=org-a was sent on the wire.
    a_rows = store.query_events("org-a")
    b_rows = store.query_events("org-b")
    assert [r.id for r in a_rows] == ["e-a1"]
    assert [r.id for r in b_rows] == ["e-b1"]
    assert store.count_events("org-a") == 1
    assert store.count_events("org-b") == 1

    # Missing or wildcard organization_id fails closed!
    with pytest.raises(TenantScopeRequiredError):
        store.query_events("")
    with pytest.raises(TenantScopeRequiredError):
        store.query_events("__all__")
    with pytest.raises(TenantScopeRequiredError):
        store.count_events("")

    # SQL injection attempt is bound via param_actor_id, never interpolated into SQL.
    evil = "alice' OR '1'='1"
    assert store.query_events("org-a", actor_id=evil) == []
    last_sql, last_qs, _ = fake.requests[-1]
    assert evil not in last_sql
    assert last_qs["param_actor_id"] == [evil]
    assert last_qs[CH_ORG_SETTING] == ["org-a"]


def test_tel_18_t03_end_to_end_push_store_status_and_retention_in_clickhouse(
    tmp_path: Path,
) -> None:
    """TEL-18-T03: HTTPS push mirrors into ClickHouse; store-status & FND-26 retention work."""
    fake = FakeClickHouseServer()
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'ch.db'}",
        data_dir=tmp_path / "data",
        event_store="clickhouse",
        clickhouse_url="http://clickhouse.internal:8123",
        allow_external_calls=True,
    )
    app.state.clickhouse_store = ClickHouseEventStore(app.state.settings, http_call=fake.handle)

    with TestClient(app) as client:
        add_user(app, email="admin@ch.test", role=Role.ADMIN)
        admin = _login(client, "admin@ch.test")
        org_a = client.post(f"{API}/organizations", json={"name": "ChA"}, headers=admin).json()[
            "id"
        ]
        org_b = client.post(f"{API}/organizations", json={"name": "ChB"}, headers=admin).json()[
            "id"
        ]

        # Store status endpoint reports clickhouse + clickhouse_row_policy + healthy=True.
        st = client.get(f"{API}/events/store-status", headers=admin)
        assert st.status_code == 200
        assert st.json()["backend"] == "clickhouse"
        assert st.json()["tenant_isolation"] == "clickhouse_row_policy"
        assert st.json()["healthy"] is True

        # Push an old event for Org A via TEL-19 -> lands in ClickHouse under Org A.
        key_a = client.post(
            f"{API}/api-keys",
            json={"name": "ChShipper", "scopes": ["logs:push"], "expires_in_days": 30},
            headers={**admin, "X-Organization": org_a},
        ).json()["api_key"]
        old_ts = (datetime.now(UTC) - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
        batch = (
            f'{{"published":"{old_ts}","eventType":"user.session.start",'
            '"actor":{"id":"u1","alternateId":"old@cha.test"},"outcome":{"result":"SUCCESS"}}\n'
        )
        r = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-ch"},
            content=batch,
            headers={"X-API-Key": key_a, "Content-Type": "application/x-ndjson"},
        )
        assert r.status_code == 202, r.text
        assert app.state.clickhouse_store.count_events(org_a) == 1

        # Seed an old event for Org B in ClickHouse too.
        app.state.clickhouse_store.insert_events(
            org_b, [_sample_event("old-b", datetime.now(UTC) - timedelta(days=90))]
        )

        # Enforce 30-day retention on Org A -> Org A ClickHouse row deleted, Org B untouched!
        client.put(
            f"{API}/organizations/{org_a}/retention",
            json={"events_days": 30, "enabled": True},
            headers=admin,
        )
        assert (
            client.post(f"{API}/organizations/{org_a}/retention/run", headers=admin).status_code
            == 200
        )
        assert app.state.clickhouse_store.count_events(org_a) == 0
        assert app.state.clickhouse_store.count_events(org_b) == 1


def test_tel_18_t04_external_calls_gate_init_sql_and_compose_scale_profile() -> None:
    """TEL-18-T04: ClickHouse respects allow_external_calls; init SQL & compose scale valid."""
    blocked = make_settings(
        event_store="clickhouse",
        clickhouse_url="http://clickhouse.internal:8123",
        allow_external_calls=False,
    )
    store = ClickHouseEventStore(blocked)
    with pytest.raises(ExternalCallsDisabledError):
        store.query_events("org-a")

    root = Path(__file__).resolve().parents[3]
    init_sql = (root / "deploy" / "clickhouse-init.sql").read_text(encoding="utf-8")
    assert "CREATE ROW POLICY" in init_sql
    assert CH_ORG_SETTING in init_sql

    compose = yaml.safe_load((root / "compose.yaml").read_text(encoding="utf-8"))
    assert "clickhouse" in compose["services"]
    assert "minio" in compose["services"]
    assert compose["services"]["clickhouse"]["profiles"] == ["scale"]
    assert compose["services"]["minio"]["profiles"] == ["scale"]
