"""FND-05: admin / analyst / viewer roles enforced on every endpoint.

The real endpoints that need roles arrive in later features, so these tests mount small stand-in
routes with the same dependency the real ones will use.
"""

import io
import json
from typing import Any

import pytest
from fastapi import APIRouter, Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from helpers import GOOD_PASSWORD, add_user, make_app
from trustgrid.api.deps import get_auth_context, require_role
from trustgrid.api.security import (
    PUBLIC_ROUTES,
    UnprotectedRouteError,
    assert_all_routes_protected,
    find_unprotected_routes,
)
from trustgrid.core.logging import configure_logging
from trustgrid.db.models import UserRecord
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role, has_at_least


class SettingsBody(BaseModel):
    theme: str


def mount_stand_in_routes(app: FastAPI, calls: list[str]) -> None:
    router = APIRouter(prefix="/api/v1")

    @router.post(
        "/stand-in-playbooks/{playbook_id}/run", dependencies=[Depends(require_role(Role.ANALYST))]
    )
    def run_playbook(playbook_id: str) -> dict[str, str]:
        calls.append("run")
        return {"ran": playbook_id}

    @router.patch("/stand-in-alerts/{alert_id}", dependencies=[Depends(require_role(Role.ANALYST))])
    def triage_alert(alert_id: str) -> dict[str, str]:
        calls.append("triage")
        return {"triaged": alert_id}

    @router.put("/stand-in-settings", dependencies=[Depends(require_role(Role.ADMIN))])
    def update_settings(body: SettingsBody) -> dict[str, str]:
        calls.append("settings")
        return {"theme": body.theme}

    @router.get("/reports", dependencies=[Depends(require_role(Role.VIEWER))])
    def list_reports() -> list[str]:
        calls.append("reports")
        return []

    app.include_router(router)


def call(client: TestClient, name: str, headers: dict[str, str]) -> Any:
    requests: dict[str, tuple[str, str, dict[str, Any] | None]] = {
        "run": ("POST", "/api/v1/stand-in-playbooks/pb-1/run", None),
        "triage": ("PATCH", "/api/v1/stand-in-alerts/al-1", None),
        "settings": ("PUT", "/api/v1/stand-in-settings", {"theme": "dark"}),
        "reports": ("GET", "/api/v1/reports", None),
    }
    method, path, body = requests[name]
    return client.request(method, path, json=body, headers=headers)


@pytest.fixture
def calls() -> list[str]:
    return []


@pytest.fixture
def app(calls: list[str]) -> FastAPI:
    application = make_app()
    mount_stand_in_routes(application, calls)
    return application


@pytest.fixture
def logs() -> io.StringIO:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    return stream


def login_as(client: TestClient, app: FastAPI, role: Role) -> dict[str, str]:
    email = f"{role.value}@example.com"
    add_user(app, email=email, role=role)
    token = client.post("/api/v1/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    return {"Authorization": f"Bearer {token.json()['access_token']}"}


@pytest.fixture
def viewer(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login_as(client, app, Role.VIEWER)


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login_as(client, app, Role.ANALYST)


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> dict[str, str]:
    return login_as(client, app, Role.ADMIN)


def test_fnd_05_viewer_cannot_modify(
    client: TestClient, viewer: dict[str, str], calls: list[str]
) -> None:
    for action in ("run", "triage", "settings"):
        response = call(client, action, viewer)
        assert response.status_code == 403, action

    assert call(client, "reports", viewer).status_code == 200  # read access is fine
    assert calls == ["reports"]  # no forbidden handler ever ran


def test_fnd_05_analyst_can_triage_alerts(client: TestClient, analyst: dict[str, str]) -> None:
    response = call(client, "triage", analyst)

    assert response.status_code == 200
    assert response.json() == {"triaged": "al-1"}
    assert call(client, "run", analyst).status_code == 200


def test_fnd_05_settings_are_admin_only(
    client: TestClient, analyst: dict[str, str], admin: dict[str, str]
) -> None:
    assert call(client, "settings", analyst).status_code == 403
    assert call(client, "settings", admin).status_code == 200


@pytest.mark.parametrize(
    ("role", "action", "allowed"),
    [
        (Role.VIEWER, "reports", True),
        (Role.VIEWER, "triage", False),
        (Role.VIEWER, "run", False),
        (Role.VIEWER, "settings", False),
        (Role.ANALYST, "reports", True),
        (Role.ANALYST, "triage", True),
        (Role.ANALYST, "run", True),
        (Role.ANALYST, "settings", False),
        (Role.ADMIN, "reports", True),
        (Role.ADMIN, "triage", True),
        (Role.ADMIN, "run", True),
        (Role.ADMIN, "settings", True),
    ],
)
def test_fnd_05_permission_matrix(
    client: TestClient, app: FastAPI, role: Role, action: str, allowed: bool
) -> None:
    headers = login_as(client, app, role)

    assert call(client, action, headers).status_code == (200 if allowed else 403)


@pytest.mark.parametrize("action", ["run", "triage", "settings", "reports"])
def test_fnd_05_no_login_is_401_not_403(client: TestClient, action: str) -> None:
    assert call(client, action, {}).status_code == 401
    assert call(client, action, {"Authorization": "Bearer junk"}).status_code == 401


def test_fnd_05_forbidden_uses_the_envelope_and_does_not_reveal_the_rule(
    client: TestClient, viewer: dict[str, str]
) -> None:
    response = call(client, "settings", viewer)

    body = response.json()
    assert body["code"] == "forbidden"
    assert body["request_id"] == response.headers["X-Request-ID"]
    assert "admin" not in response.text.lower()
    assert "analyst" not in response.text.lower()


def test_fnd_05_forbidden_requests_are_logged(
    client: TestClient, viewer: dict[str, str], logs: io.StringIO
) -> None:
    client.put("/api/v1/stand-in-settings?token=abc123", json={"theme": "x"}, headers=viewer)

    events = [json.loads(line) for line in logs.getvalue().splitlines() if line.strip()]
    denied = next(e for e in events if e["event"] == "access_denied")
    assert denied["role"] == "viewer"
    assert denied["required_role"] == "admin"
    assert denied["method"] == "PUT"
    assert denied["path"] == "/api/v1/stand-in-settings"
    assert denied["user_id"]
    assert "abc123" not in logs.getvalue()
    assert viewer["Authorization"].split()[1] not in logs.getvalue()


def test_fnd_05_role_is_checked_before_the_request_body(
    client: TestClient, viewer: dict[str, str]
) -> None:
    response = client.put("/api/v1/stand-in-settings", json={"wrong": 1}, headers=viewer)

    assert response.status_code == 403  # a forbidden caller learns nothing about the schema


def test_fnd_05_role_changes_apply_to_existing_tokens(
    client: TestClient, app: FastAPI, viewer: dict[str, str]
) -> None:
    assert call(client, "triage", viewer).status_code == 403

    with session_scope(app.state.session_factory) as session:
        record = session.query(UserRecord).filter_by(email="viewer@example.com").one()
        record.role = Role.ANALYST.value
    assert call(client, "triage", viewer).status_code == 200

    with session_scope(app.state.session_factory) as session:
        record = session.query(UserRecord).filter_by(email="viewer@example.com").one()
        record.role = Role.VIEWER.value
    assert call(client, "triage", viewer).status_code == 403


@pytest.mark.parametrize(
    ("actual", "minimum", "expected"),
    [
        (Role.VIEWER, Role.VIEWER, True),
        (Role.VIEWER, Role.ANALYST, False),
        (Role.VIEWER, Role.ADMIN, False),
        (Role.ANALYST, Role.VIEWER, True),
        (Role.ANALYST, Role.ANALYST, True),
        (Role.ANALYST, Role.ADMIN, False),
        (Role.ADMIN, Role.VIEWER, True),
        (Role.ADMIN, Role.ANALYST, True),
        (Role.ADMIN, Role.ADMIN, True),
    ],
)
def test_fnd_05_role_hierarchy(actual: Role, minimum: Role, expected: bool) -> None:
    assert has_at_least(actual, minimum) is expected


def test_fnd_05_every_real_route_is_public_by_decision_or_protected() -> None:
    assert find_unprotected_routes(make_app()) == []


def test_fnd_05_the_public_route_list_is_deliberate() -> None:
    # Adding a public endpoint must be a conscious change that updates this test as well.
    assert {
        ("GET", "/api/v1/health"),
        # Prometheus metrics (PLT-12): accepts TRUSTGRID_METRICS_TOKEN or an admin JWT
        ("GET", "/api/v1/metrics"),
        # Scoped API key self-check (FND-27): authenticated by X-API-Key / Bearer tgk_live_...
        ("GET", "/api/v1/api-keys/verify"),
        # HTTPS log push for shippers (TEL-19): authenticated by scoped API key (logs:push)
        ("POST", "/api/v1/ingest/push"),
        ("POST", "/api/v1/auth/login"),
        ("POST", "/api/v1/auth/refresh"),
        # the second step of a sign-in: the caller has no token yet, only a signed challenge
        ("POST", "/api/v1/auth/mfa/verify"),
        # passkey sign-in (FND-23): WebAuthn challenge and signed assertion before tokens exist
        ("POST", "/api/v1/auth/passkeys/login/options"),
        ("POST", "/api/v1/auth/passkeys/login/verify"),
        # single sign-on (FND-16): whether it is on, going to the provider, and coming back
        ("GET", "/api/v1/auth/sso"),
        ("GET", "/api/v1/auth/sso/login"),
        ("GET", "/api/v1/auth/sso/callback"),
        # SAML 2.0 Service Provider endpoints (FND-22)
        ("GET", "/api/v1/auth/saml/{organization_id}/metadata"),
        ("GET", "/api/v1/auth/saml/{organization_id}/start"),
        ("POST", "/api/v1/auth/saml/{organization_id}/acs"),
        # SCIM 2.0 directory sync (FND-22): authenticated by org-scoped SCIM bearer token
        ("GET", "/api/v1/scim/v2/Users"),
        ("POST", "/api/v1/scim/v2/Users"),
        ("GET", "/api/v1/scim/v2/Users/{user_id}"),
        ("PUT", "/api/v1/scim/v2/Users/{user_id}"),
        ("PATCH", "/api/v1/scim/v2/Users/{user_id}"),
        ("DELETE", "/api/v1/scim/v2/Users/{user_id}"),
    } == PUBLIC_ROUTES


def test_fnd_05_an_unprotected_route_is_detected_and_refused() -> None:
    app = make_app()
    router = APIRouter(prefix="/api/v1")

    @router.get("/forgotten")
    def forgotten() -> list[str]:
        return []

    @router.post("/also-forgotten")
    def also_forgotten() -> list[str]:
        return []

    @router.get("/guarded", dependencies=[Depends(get_auth_context)])
    def guarded() -> list[str]:
        return []

    app.include_router(router)

    assert find_unprotected_routes(app) == ["GET /api/v1/forgotten", "POST /api/v1/also-forgotten"]
    with pytest.raises(UnprotectedRouteError, match="GET /api/v1/forgotten"):
        assert_all_routes_protected(app)


def test_fnd_05_role_protected_routes_count_as_protected() -> None:
    app = make_app()
    mount_stand_in_routes(app, [])

    assert find_unprotected_routes(app) == []


def test_fnd_05_a_stale_public_entry_is_an_error() -> None:
    app = make_app()

    with pytest.raises(UnprotectedRouteError, match="no such route"):
        assert_all_routes_protected(app, public=PUBLIC_ROUTES | {("GET", "/api/v1/gone")})


def test_fnd_05_the_guard_really_sees_the_apps_routes() -> None:
    # Guards against a vacuous pass: if route discovery broke, "no unprotected routes" would be
    # true of an app that was never inspected.
    from trustgrid.api.security import _routes

    seen = {(method, path) for method, path, _ in _routes(make_app())}

    assert seen >= PUBLIC_ROUTES
    assert ("POST", "/api/v1/auth/logout") in seen
    assert ("GET", "/api/v1/users/me") in seen


def test_fnd_05_raw_and_mounted_routes_are_not_overlooked() -> None:
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse

    app = make_app()
    app.add_route("/raw", lambda request: PlainTextResponse("open"), methods=["GET"])
    app.mount("/static-files", Starlette())

    unprotected = find_unprotected_routes(app)

    assert "GET /raw" in unprotected
    assert any(item.endswith("/static-files") for item in unprotected)


def test_fnd_05_the_app_refuses_to_start_with_an_open_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from trustgrid.api import app as application
    from trustgrid.api.routes import users

    open_router = APIRouter(prefix="/users")

    @open_router.get("/oops")
    def oops() -> list[str]:
        return []

    monkeypatch.setattr(users, "router", open_router)
    # A process builds its endpoints once: build them here as a freshly started one would.
    monkeypatch.setattr(application, "_v1", application._v1.__wrapped__)

    with pytest.raises(UnprotectedRouteError, match="GET /api/v1/users/oops"):
        make_app()
