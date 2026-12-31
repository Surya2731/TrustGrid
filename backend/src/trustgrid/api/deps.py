"""Shared request dependencies: a database session, the auth service and the current user."""

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Annotated, Literal

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from trustgrid.audit.recorder import AuditActor, bind_actor
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.auth.policy import extract_client_ip
from trustgrid.auth.service import AuthContext, AuthService
from trustgrid.core.errors import (
    AccessRestrictedError,
    ForbiddenError,
    InvalidRequestError,
    NotFoundError,
    UnauthorizedError,
)
from trustgrid.core.logging import get_logger
from trustgrid.db.models import OrganizationRecord
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.tenancy import scope_session
from trustgrid.guided import ORGANIZATION_ID as GUIDED_DEMO
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role, has_at_least

log = get_logger("trustgrid.rbac")
_bearer = HTTPBearer(auto_error=False)  # we raise our own 401 so it uses the error envelope


def get_db(request: Request) -> Iterator[Session]:
    session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


DbSession = Annotated[Session, Depends(get_db)]


def get_auth_service(request: Request, session: DbSession) -> AuthService:
    return AuthService(session, request.app.state.settings)


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]


def get_auth_context(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    service: AuthServiceDep,
    session: DbSession,
) -> AuthContext:
    if credentials is None:
        raise UnauthorizedError
    auth = service.authenticate(credentials.credentials, client_ip=extract_client_ip(request))
    # From here on, every change made through this session is recorded as this user's (FND-06).
    bind_actor(session, AuditActor(auth.user.id, auth.user.email, auth.user.role.value))
    return auth


CurrentAuth = Annotated[AuthContext, Depends(get_auth_context)]


@dataclass(frozen=True)
class Access:
    """What a route asks of the caller. Every check made by this module carries one, so the
    startup guard (api/security.py) can see that a route declares its access rule."""

    kind: Literal["permission", "role", "authenticated"]
    permission: Permission | None = None
    role: Role | None = None


def _marked(check: Callable[..., AuthContext], access: Access) -> Callable[..., AuthContext]:
    check.access = access  # type: ignore[attr-defined]
    return check


def require_authenticated() -> Callable[..., AuthContext]:
    """For routes that any signed-in user may call whatever their role (their own profile)."""

    def check(auth: CurrentAuth) -> AuthContext:
        return auth

    return _marked(check, Access("authenticated"))


ORGANIZATION_HEADER = "X-Organization"
# Permissions that manage organizations themselves: these work across all of them.
_UNSCOPED = frozenset({Permission.ORGANIZATIONS_READ, Permission.ORGANIZATIONS_MANAGE})
# Changes that must say which organization they are for once there is more than one.
_NEEDS_ORGANIZATION = frozenset(
    {
        Permission.IMPORTS_WRITE,
        Permission.EVENTS_WRITE,
        Permission.COLLECTORS_MANAGE,
        Permission.IDENTITIES_CLASSIFY,
        Permission.DATASETS_PURGE,
        Permission.LISTS_MANAGE,
        Permission.RESPONSE_RUN,
    }
)


def _scope_request(
    request: Request, session: Session, auth: AuthContext, needed: Permission
) -> None:
    """Decide which organization's data this request may see, and limit the session to it.

    An enterprise or customer account is always limited to its own organization, whatever header
    it sends. Platform staff see every organization unless they name one with
    X-Organization; a change (import, classify, purge) must name one when more than one exists, so
    nothing is ever guessed."""
    user = auth.user
    if user.role in ORGANIZATION_ROLES:
        organization = (
            session.get(OrganizationRecord, user.organization_id) if user.organization_id else None
        )
        if organization is None or not organization.active:
            log.warning("user_without_active_organization", user_id=user.id)
            raise ForbiddenError
        scope_session(session, organization.id)
        return
    named = request.headers.get(ORGANIZATION_HEADER)
    repository = OrganizationRepository(session)
    if named:
        if repository.get(named) is None:
            raise NotFoundError("Organization not found")
        scope_session(session, named)
    elif needed in _NEEDS_ORGANIZATION:
        # The guided demo's own organization (UI-14) does not count, and nothing is put into it
        # unless it is named: not even when it is the only one.
        every = repository.ids(limit=3)
        known = [one for one in every if one != GUIDED_DEMO]
        if len(known) > 1 or (every and not known):
            raise InvalidRequestError(
                (
                    "There is more than one organization: name the one to use"
                    if known
                    else "There is only the guided demo's organization: name it to use it"
                )
                + f" with the {ORGANIZATION_HEADER} header"
            )
        scope_session(session, known[0] if known else None)


_RESTRICTIONS = {
    "password_change": ("password_change_required", "Choose a new password before continuing"),
    "mfa_enrolment": ("mfa_enrolment_required", "Set up an authenticator app before continuing"),
}


def _refuse_if_restricted(auth: AuthContext) -> None:
    """A user who must change their password or enrol MFA can use only the routes that let them
    do that (those that need nothing but a signed-in user)."""
    if auth.restriction is not None:
        code, message = _RESTRICTIONS[auth.restriction]
        raise AccessRestrictedError(code, message)


def require_permission(permission: Permission) -> Callable[..., AuthContext]:
    """A dependency that lets through signed-in users whose role holds `permission`.

    The user and role are read from the database on every request, so a role change or a disabled
    account takes effect immediately. A role that is not in the matrix holds nothing.
    """

    def check(request: Request, auth: CurrentAuth, session: DbSession) -> AuthContext:
        _refuse_if_restricted(auth)
        if permission not in permissions_of(auth.user.role):
            log.warning(
                "access_denied",
                user_id=auth.user.id,
                role=auth.user.role.value,
                required_permission=permission.value,
                method=request.method,
                path=request.url.path,
            )
            raise ForbiddenError
        if permission not in _UNSCOPED:
            _scope_request(request, session, auth, permission)
        return auth

    return _marked(check, Access("permission", permission=permission))


def require_role(minimum: Role) -> Callable[..., AuthContext]:
    """A dependency that lets through signed-in users whose role is `minimum` or higher.

    The legacy ladder, kept for the original three roles; new routes use require_permission.
    The user and role are read from the database on every request, so a role change or a disabled
    account takes effect immediately, even for tokens already issued.
    """

    def check(request: Request, auth: CurrentAuth) -> AuthContext:
        if not has_at_least(auth.user.role, minimum):
            log.warning(
                "access_denied",
                user_id=auth.user.id,
                role=auth.user.role.value,
                required_role=minimum.value,
                method=request.method,
                path=request.url.path,
            )
            raise ForbiddenError
        return auth

    return _marked(check, Access("role", role=minimum))


AuthenticatedUser = Annotated[AuthContext, Depends(require_authenticated())]
