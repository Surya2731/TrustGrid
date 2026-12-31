"""FND-14: a route that checks no permission is refused at startup."""

import pytest
from fastapi import APIRouter, Depends

from helpers import make_app
from trustgrid.api.deps import get_auth_context
from trustgrid.api.security import MissingPermissionError, assert_all_routes_have_access_rule


def test_fnd_14_t04_every_real_route_declares_a_permission() -> None:
    assert_all_routes_have_access_rule(make_app())


def test_fnd_14_t04_a_route_that_only_checks_login_is_refused_and_named() -> None:
    app = make_app()
    router = APIRouter(prefix="/api/v1")

    @router.get("/loose", dependencies=[Depends(get_auth_context)])
    def loose() -> list[str]:
        return []

    app.include_router(router)
    with pytest.raises(MissingPermissionError, match="GET /api/v1/loose"):
        assert_all_routes_have_access_rule(app)
