"""PLT-01: versioned REST API skeleton with generated OpenAPI documentation."""

import os
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from helpers import make_settings
from trustgrid import __version__
from trustgrid.api.app import create_app
from trustgrid.core.errors import ConfigError


def test_plt_01_openapi_schema_is_served(client: TestClient) -> None:
    response = client.get("/openapi.json")

    schema = response.json()
    assert response.status_code == 200
    assert schema["openapi"].startswith("3.")
    assert schema["info"]["title"] == "TRUSTGRID"
    assert schema["info"]["version"] == __version__
    assert "/api/v1/health" in schema["paths"]
    assert client.get("/docs").status_code == 200


def test_plt_01_routes_live_under_the_versioned_prefix(client: TestClient) -> None:
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "version": __version__,
        "environment": "test",
        "data_mode": "demo",
        "database": "ok",
    }
    unversioned = client.get("/health")
    assert unversioned.status_code == 404
    assert unversioned.json()["code"] == "not_found"


def test_plt_01_every_documented_route_is_versioned(client: TestClient) -> None:
    paths = client.get("/openapi.json").json()["paths"]

    assert all(path.startswith("/api/v1/") for path in paths)


def test_plt_01_health_reports_unavailable_database_without_leaking_details(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class BrokenSession:
        def execute(self, *_args: Any, **_kwargs: Any) -> None:
            raise OperationalError("SELECT 1", {}, Exception("cannot reach db.internal:5432"))

        def close(self) -> None:
            return None

    app = create_app(make_settings(), session_factory=BrokenSession)  # type: ignore[arg-type]
    with TestClient(app, raise_server_exceptions=False) as running:
        response = running.get("/api/v1/health")

    body = response.json()
    assert response.status_code == 503
    assert body["code"] == "database_unavailable"
    assert "db.internal" not in response.text
    assert body["request_id"] == response.headers["X-Request-ID"]


def test_plt_01_cors_allows_only_configured_origins() -> None:
    app = create_app(make_settings(allowed_origins=["http://localhost:5173"]))
    with TestClient(app) as running:
        allowed = running.get("/api/v1/health", headers={"Origin": "http://localhost:5173"})
        denied = running.get("/api/v1/health", headers={"Origin": "https://evil.example"})
        preflight = running.options(
            "/api/v1/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "Authorization, X-Request-ID",
            },
        )

    assert allowed.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "access-control-allow-origin" not in denied.headers
    assert preflight.status_code == 200
    assert "x-request-id" in preflight.headers["access-control-allow-headers"].lower()
    assert "X-Request-ID" in allowed.headers["access-control-expose-headers"]


def test_plt_01_docs_are_hidden_in_production() -> None:
    key = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="  # production needs an MFA key (FND-13)
    app = create_app(make_settings(env="prod", mfa_encryption_key=key))
    with TestClient(app) as running:
        assert running.get("/openapi.json").status_code == 404
        assert running.get("/docs").status_code == 404
        assert running.get("/api/v1/health").status_code == 200


def test_plt_01_app_refuses_to_start_without_valid_configuration(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name in [k for k in os.environ if k.startswith("TRUSTGRID_")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ConfigError, match="TRUSTGRID_JWT_SECRET"):
        create_app()


def test_plt_01_database_is_released_on_shutdown(tmp_path: Path) -> None:
    db = tmp_path / "data" / "trustgrid.db"
    app = create_app(make_settings(db_url=f"sqlite:///{db}"))

    with TestClient(app) as running:
        assert running.get("/api/v1/health").status_code == 200
        engine = app.state.engine

    assert db.exists()
    assert engine.pool.checkedout() == 0
