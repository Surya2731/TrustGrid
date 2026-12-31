"""FND-15-T08: every query on a table that holds organization data carries an organization filter.

A customer and a staff member with an organization header call every read route while the SQL is
recorded. Any statement that reads or changes a tenant table without the filter fails the test, so
a new query that forgets it is caught here instead of leaking another organization's rows.
"""

import re
from collections.abc import Iterator
from typing import get_args

import pytest
from fastapi import FastAPI
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient
from sqlalchemy import event

from helpers import GOOD_PASSWORD, add_user, make_app
from incident_helpers import NOW, alerts, detect, incidents, machine_login, store
from trustgrid.api.schemas_platform import ExportKind
from trustgrid.api.security import route_access
from trustgrid.db.base import Base
from trustgrid.schemas.user import Role

API = "/api/v1"
TENANT_TABLES = (
    "identities",
    "imports",
    "events",
    "dataset_purges",
    "permission_grants",
    "role_grants",
    "credentials",
    "mfa_methods",
    "hr_records",
    "access_links",
    "integrations",
    "correlation_decisions",
    "quarantined_events",
    "collectors",
    "collector_runs",
    "alerts",
    "incidents",
    "incident_activity",
    "incident_evidence",
    "supply_projects",
    "supply_packages",
    "supply_changes",
    "infra_assets",
    "people",
    "reference_entries",
    "simulated_targets",
    "playbook_runs",
    "run_actions",
    "elevations",
    "verifications",
    "live_connections",
    "background_jobs",
    "identity_risk_snapshots",
    "organization_risk_snapshots",
    "organization_policies",
    "audit_export_targets",
    "retention_policies",
    "saml_providers",
    "saml_assertions_used",
    "scim_tokens",
    "api_keys",
    "raw_log_objects",
)
ROOT_OR_CHILD = re.compile(
    r"\b(?:FROM|JOIN|UPDATE|INTO)\s+(" + "|".join(TENANT_TABLES) + r")\b", re.IGNORECASE
)


def sign_in(client: TestClient, app: FastAPI, role: Role, org: str | None = None) -> dict[str, str]:
    email = f"{role.value}-guard@example.com"
    add_user(app, email=email, role=role, organization_id=org)
    token = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


def read_routes(app: FastAPI) -> list[str]:
    paths = []
    for context in iter_route_contexts(app.routes):
        path = context.path or ""
        access = route_access(context)
        is_read = path.startswith(API) and "GET" in (context.methods or set())
        # the organization routes work across all organizations, by design
        if is_read and access and access.kind == "permission" and "organizations" not in path:
            paths.append(path)
    return paths


@pytest.fixture
def world() -> Iterator[tuple[TestClient, FastAPI, dict[str, str]]]:
    app = make_app()
    with TestClient(app) as client:
        admin = sign_in(client, app, Role.ADMIN)
        orgs = {}
        for name in ("A", "B"):
            orgs[name] = client.post(
                f"{API}/organizations", json={"name": name}, headers=admin
            ).json()["id"]
        for name, org in orgs.items():
            for kind, body in (
                ("identities", f"source,external_id,name\naws,alice-{name},Alice\n"),
                ("permissions", f"source,external_id,permission\naws,alice-{name},s3:*\n"),
                ("roles", f"source,external_id,role\naws,alice-{name},Domain Admins\n"),
                ("credentials", f"source,external_id,credential_id\naws,alice-{name},k1\n"),
                ("mfa", f"source,external_id,method\naws,alice-{name},sms\n"),
                (
                    "access_links",
                    f"kind,from_type,source,from,to\nmember_of,identity,aws,alice-{name},ops\n",
                ),
                (
                    "integrations",
                    f"source,external_id,vendor,name,scopes\naws,app-{name},Zoom,Zoom,openid\n",
                ),
                ("hr", f"employee_id,name,email\nE-{name},Alice,alice-{name}@x.test\n"),
                (
                    "infrastructure",
                    f"name,kind,internet_facing,log_source_id\nesx-{name},hypervisor,no,okta\n",
                ),
                ("people", f"reference,name,device_id\nC-{name},Alice,laptop-{name}\n"),
            ):
                response = client.post(
                    f"{API}/imports",
                    params={"import_type": kind},
                    content=body,
                    headers={**admin, "X-Organization": org, "Content-Type": "text/csv"},
                )
                assert response.status_code < 300, response.text
            made = client.post(
                f"{API}/collectors",
                json={"pack_id": "okta", "name": name, "source_id": "okta"},
                headers={**admin, "X-Organization": org},
            )
            assert made.status_code == 201, made.text
            sent = client.post(  # an application's dependency list (TRM-07)
                f"{API}/supply/projects",
                params={"name": name, "filename": "requirements.txt"},
                content="requests==2.28.1\n",
                headers={**admin, "X-Organization": org, "Content-Type": "text/plain"},
            )
            assert sent.status_code == 201, sent.text
            store(app, machine_login(NOW), org)  # an alert, and an incident over it (TEL-04)
            detect(app, org)
        yield client, app, orgs


def test_fnd_15_t08_the_guard_knows_every_table_with_an_organization() -> None:
    owned = {name for name, table in Base.metadata.tables.items() if "organization_id" in table.c}
    # An account and an audit entry may belong to no organization; their routes are tested apart.
    assert owned - {"users", "audit_log"} <= set(TENANT_TABLES)


def test_fnd_15_t08_every_tenant_query_has_an_organization_filter(
    world: tuple[TestClient, FastAPI, dict[str, str]],
) -> None:
    client, app, orgs = world
    statements: list[str] = []

    def record(_conn: object, _cursor: object, statement: str, *_rest: object) -> None:
        statements.append(statement)

    event.listen(app.state.engine, "before_cursor_execute", record)
    customer = sign_in(client, app, Role.CUSTOMER, orgs["A"])
    enterprise = sign_in(client, app, Role.ENTERPRISE, orgs["A"])
    staff = sign_in(client, app, Role.ANALYST)
    collector = client.get(f"{API}/collectors", headers=enterprise).json()["items"][0]["id"]
    alice = client.get(f"{API}/identities", headers=customer).json()["items"][0]["id"]
    project = client.get(f"{API}/supply/projects", headers=enterprise).json()["items"][0]["id"]
    incident = incidents(client, enterprise)[0]["id"]
    alert = alerts(client, enterprise)[0]["id"]
    statements.clear()
    checked = 0
    paths = [
        path.replace("{kind}", kind)
        for path in read_routes(app)
        if not path.startswith(f"{API}/auth/sso")  # public, and off here: no session to scope
        for kind in (get_args(ExportKind) if "{kind}" in path else ("",))
    ]
    assert f"{API}/exports/identities" in paths
    for path in paths:
        url = path.replace("{identity_id}", alice).replace("{import_id}", "x")
        url = url.replace("{collector_id}", collector).replace("{project_id}", project)
        url = url.replace("{incident_id}", incident).replace("{alert_id}", alert)
        url = url.replace("{job_id}", "x")
        needs = {"entity": "x"} if path.endswith("/timeline") else None  # its one required input
        if path == f"{API}/supply/affected":
            needs = {"package": "requests"}
        elif path.startswith((f"{API}/trust/affected", f"{API}/trust/revocation-plan")):
            needs = {"vendor": "Zoom"}
        for headers in (customer, enterprise, {**staff, "X-Organization": orgs["B"]}):
            response = client.get(url, headers=headers, params=needs)
            assert response.status_code in (200, 403, 404), (path, response.status_code)
            checked += 1
    assert checked >= 20

    touches_tenant = [s for s in statements if ROOT_OR_CHILD.search(s)]
    unfiltered = [s for s in touches_tenant if "organization_id" not in s]
    assert unfiltered == []
    assert touches_tenant  # the sweep did reach the tenant tables
