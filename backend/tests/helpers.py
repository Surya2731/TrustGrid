"""Helpers shared by tests in several folders."""

import os
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI

from trustgrid.api.app import create_app
from trustgrid.auth.service import AuthService
from trustgrid.core.config import Settings
from trustgrid.db.base import Base
from trustgrid.db.session import session_scope
from trustgrid.schemas.user import Role

TEST_SECRET = "api-test-secret-0123456789-abcdefghij"  # noqa: S105
GOOD_PASSWORD = "correct horse battery staple"  # noqa: S105


def make_settings(**overrides: Any) -> Settings:
    """Settings for tests: in-memory database, known secret, and no .env file."""
    values: dict[str, Any] = {"jwt_secret": TEST_SECRET, "db_url": "sqlite://", "env": "test"}
    values["collect_scheduler"] = False  # tests run collectors themselves
    values["data_dir"] = Path(tempfile.gettempdir()) / f"trustgrid-tests-{os.getpid()}"
    values.update(overrides)
    return Settings(_env_file=None, **values)


def make_app(**overrides: Any) -> FastAPI:
    """An app whose in-memory database already has all tables."""
    app = create_app(make_settings(**overrides))
    Base.metadata.create_all(app.state.engine)
    return app


def add_user(
    app: FastAPI,
    email: str = "analyst@example.com",
    password: str = GOOD_PASSWORD,
    role: Role = Role.ANALYST,
    organization_id: str | None = None,
) -> str:
    """Create a user directly through the service and return its id."""
    with session_scope(app.state.session_factory) as session:
        return (
            AuthService(session, app.state.settings)
            .create_user(email, password, role, organization_id)
            .id
        )
