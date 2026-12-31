"""Fail-closed route protection (FND-05).

Every API route must either require a signed-in user (directly or through require_role) or be
listed in PUBLIC_ROUTES. create_app checks this at startup, so a route added without access
control stops the app from starting instead of being quietly exposed.
"""

from collections.abc import Iterable, Sequence
from typing import Any

from fastapi import FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.routing import iter_route_contexts

from trustgrid.api.deps import Access, get_auth_context

# The only endpoints reachable without signing in. Changing this list is a security decision.
PUBLIC_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/metrics"),
        ("GET", "/api/v1/api-keys/verify"),
        ("POST", "/api/v1/ingest/push"),
        ("POST", "/api/v1/auth/login"),
        ("POST", "/api/v1/auth/refresh"),
        ("POST", "/api/v1/auth/mfa/verify"),
        ("POST", "/api/v1/auth/passkeys/login/options"),
        ("POST", "/api/v1/auth/passkeys/login/verify"),
        ("GET", "/api/v1/auth/sso"),
        ("GET", "/api/v1/auth/sso/login"),
        ("GET", "/api/v1/auth/sso/callback"),
        ("GET", "/api/v1/auth/saml/{organization_id}/metadata"),
        ("GET", "/api/v1/auth/saml/{organization_id}/start"),
        ("POST", "/api/v1/auth/saml/{organization_id}/acs"),
        ("GET", "/api/v1/scim/v2/Users"),
        ("POST", "/api/v1/scim/v2/Users"),
        ("GET", "/api/v1/scim/v2/Users/{user_id}"),
        ("PUT", "/api/v1/scim/v2/Users/{user_id}"),
        ("PATCH", "/api/v1/scim/v2/Users/{user_id}"),
        ("DELETE", "/api/v1/scim/v2/Users/{user_id}"),
    }
)
# An app, or its routes when the caller has already resolved them (that is the slow part).
Served = FastAPI | Sequence[Any]
_IGNORED_METHODS = {"HEAD", "OPTIONS"}
# FastAPI's built-in documentation pages. They are switched off in production (see create_app).
_DOCS_PATHS = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


class UnprotectedRouteError(RuntimeError):
    """A route has no access control and is not on the public list."""


def _requires_login(dependant: Dependant) -> bool:
    return any(
        dep.call is get_auth_context or _requires_login(dep) for dep in dependant.dependencies
    )


def route_contexts(app: Served) -> Iterable[Any]:
    return iter_route_contexts(app.routes) if isinstance(app, FastAPI) else app


def _routes(app: Served) -> list[tuple[str, str, Dependant | None]]:
    """Every (method, path, dependencies) the app serves, with nested routers resolved.

    A route with no dependency information (a raw Starlette route or a mounted app) gets None, so
    the checks below treat it as unprotected instead of overlooking it.
    """
    found: list[tuple[str, str, Dependant | None]] = []
    for context in route_contexts(app):
        path = context.path or ""
        if path in _DOCS_PATHS:
            continue
        dependant = getattr(context, "dependant", None)
        methods = sorted((context.methods or {"ANY"}) - _IGNORED_METHODS)
        found.extend((method, path, dependant) for method in methods)
    return found


def find_unprotected_routes(
    app: Served, public: frozenset[tuple[str, str]] = PUBLIC_ROUTES
) -> list[str]:
    return sorted(
        f"{method} {path}"
        for method, path, dependant in _routes(app)
        if (method, path) not in public and (dependant is None or not _requires_login(dependant))
    )


def assert_all_routes_protected(
    app: Served, public: frozenset[tuple[str, str]] = PUBLIC_ROUTES
) -> None:
    unprotected = find_unprotected_routes(app, public)
    if unprotected:
        raise UnprotectedRouteError("Routes without access control: " + ", ".join(unprotected))
    existing = {(method, path) for method, path, _ in _routes(app)}
    stale = sorted(f"{method} {path}" for method, path in public - existing)
    if stale:
        raise UnprotectedRouteError("Public list names no such route: " + ", ".join(stale))


class MissingPermissionError(RuntimeError):
    """A route that is not public does not say who may call it."""


def _access_of(dependant: Dependant) -> Access | None:
    for dep in dependant.dependencies:
        found = getattr(dep.call, "access", None)
        if isinstance(found, Access):
            return found
        nested = _access_of(dep)
        if nested is not None:
            return nested
    return None


def route_access(context: Any) -> Access | None:
    """The access rule a route declares (a permission, a role or "any signed-in user"), or None."""
    dependant = getattr(context, "dependant", None)
    return None if dependant is None else _access_of(dependant)


def assert_all_routes_have_access_rule(
    app: Served, public: frozenset[tuple[str, str]] = PUBLIC_ROUTES
) -> None:
    """Stricter than being signed in: every route must name the permission it needs (FND-14), so a
    route that only checks login cannot be added by accident."""
    missing = sorted(
        f"{method} {path}"
        for context in route_contexts(app)
        if (path := context.path or "") not in _DOCS_PATHS
        for method in sorted((context.methods or {"ANY"}) - _IGNORED_METHODS)
        if (method, path) not in public and route_access(context) is None
    )
    if missing:
        raise MissingPermissionError("Routes without a permission: " + ", ".join(missing))
