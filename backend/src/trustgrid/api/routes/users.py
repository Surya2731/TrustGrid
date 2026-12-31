"""Application users: your own profile, and managing others (FND-12). A platform administrator
manages everyone; an enterprise administrator the accounts of their own organization (FND-17)."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response

from trustgrid.api.deps import AuthenticatedUser, DbSession, require_permission
from trustgrid.api.schemas import (
    CurrentUserResponse,
    ErrorResponse,
    TemporaryPassword,
    UserCreate,
    UserDetail,
    UserPage,
    UserUpdate,
)
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.auth.service import AuthContext
from trustgrid.auth.user_admin import (
    add_user,
    change_user,
    organization_limit,
    remove_sso_link,
    reset_mfa,
    reset_password,
    visible_user,
)
from trustgrid.db.auth_repository import UserRepository
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.schemas.user import Role, UserAccount

router = APIRouter(prefix="/users", tags=["users"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.USERS_READ))]
Manager = Annotated[AuthContext, Depends(require_permission(Permission.USERS_MANAGE))]

_ERRORS = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}


def user_detail(user: UserAccount) -> UserDetail:
    locked = user.locked_until is not None and user.locked_until > datetime.now(UTC)
    return UserDetail(
        id=user.id,
        email=user.email,
        role=user.role,
        organization_id=user.organization_id,
        active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        must_change_password=user.must_change_password,
        locked=locked,
        sso_linked=user.sso_linked,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


@router.get(
    "/me",
    summary="Current user and role",
    operation_id="get_current_user",
    response_model=CurrentUserResponse,
    responses={401: {"model": ErrorResponse, "description": "Authentication required"}},
)
def get_current_user(auth: AuthenticatedUser, session: DbSession) -> CurrentUserResponse:
    user = auth.user
    organization = (
        OrganizationRepository(session).get(user.organization_id) if user.organization_id else None
    )
    return CurrentUserResponse(
        id=user.id,
        email=user.email,
        role=user.role,
        organization_id=user.organization_id,
        organization_name=organization.name if organization else None,
        permissions=sorted(p.value for p in permissions_of(user.role)),
        mfa_enabled=user.mfa_enabled,
        restriction=auth.restriction,
    )


@router.get(
    "",
    summary="List application users",
    operation_id="list_users",
    response_model=UserPage,
    responses=_ERRORS,  # type: ignore[arg-type]
)
def list_users(
    auth: Reader,
    session: DbSession,
    role: Annotated[Role | None, Query()] = None,
    active: Annotated[bool | None, Query()] = None,
    organization_id: Annotated[str | None, Query(max_length=36)] = None,
    search: Annotated[str | None, Query(max_length=100, description="Part of an email")] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> UserPage:
    users, total = UserRepository(session).search(
        role=role,
        active=active,
        # an enterprise administrator sees their own organization, whatever they ask for
        organization_id=organization_limit(auth.user) or organization_id,
        search=search,
        limit=page_size,
        offset=(page - 1) * page_size,
    )
    return UserPage(
        items=[user_detail(u) for u in users], total=total, page=page, page_size=page_size
    )


@router.post(
    "",
    summary="Create an application user",
    operation_id="create_user",
    status_code=201,
    response_model=UserDetail,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        409: {"model": ErrorResponse, "description": "The email is already used"},
        422: {"model": ErrorResponse, "description": "A weak password or invalid input"},
    },
)
def create_user(body: UserCreate, auth: Manager, session: DbSession) -> UserDetail:
    user = add_user(
        session,
        actor=auth.user,
        email=body.email,
        password=body.password,
        role=body.role,
        organization_id=body.organization_id,
        must_change_password=body.must_change_password,
    )
    return user_detail(user)


@router.get(
    "/{user_id}",
    summary="One application user",
    operation_id="get_user",
    response_model=UserDetail,
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "No such user"}},  # type: ignore[dict-item]
)
def get_user(user_id: str, auth: Reader, session: DbSession) -> UserDetail:
    return user_detail(visible_user(session, auth.user, user_id))


@router.patch(
    "/{user_id}",
    summary="Change a user's role or active state",
    description=(
        "A role change applies to the user's existing sessions at once. Disabling a user ends "
        "all their sessions. The last active administrator cannot be demoted or disabled."
    ),
    operation_id="update_user",
    response_model=UserDetail,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        404: {"model": ErrorResponse, "description": "No such user"},
        409: {"model": ErrorResponse, "description": "That would leave no active administrator"},
        422: {"model": ErrorResponse, "description": "Invalid change"},
    },
)
def update_user(user_id: str, body: UserUpdate, auth: Manager, session: DbSession) -> UserDetail:
    user = change_user(
        session,
        actor=auth.user,
        user_id=user_id,
        role=body.role,
        active=body.active,
        organization_id=body.organization_id,
        organization_given="organization_id" in body.model_fields_set,
    )
    return user_detail(user)


@router.post(
    "/{user_id}/reset-password",
    summary="Reset a user's password",
    description=(
        "Sets a random temporary password, shown once in the answer. The user must change it at "
        "their next sign-in, and all their sessions end. Refused for somebody who signs in through "
        "the identity provider and may not use a password."
    ),
    operation_id="reset_user_password",
    response_model=TemporaryPassword,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        404: {"model": ErrorResponse, "description": "No such user"},
        409: {"model": ErrorResponse, "description": "They use single sign-on"},
    },
)
def reset_user_password(
    user_id: str, request: Request, response: Response, auth: Manager, session: DbSession
) -> TemporaryPassword:
    temporary = reset_password(
        session, actor=auth.user, user_id=user_id, settings=request.app.state.settings
    )
    response.headers["Cache-Control"] = "no-store"
    return TemporaryPassword(temporary_password=temporary)


@router.post(
    "/{user_id}/reset-mfa",
    summary="Clear a user's MFA so they enrol again",
    description="Removes their authenticator app and recovery codes and ends their sessions.",
    operation_id="reset_user_mfa",
    response_model=UserDetail,
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "No such user"}},  # type: ignore[dict-item]
)
def reset_user_mfa(user_id: str, auth: Manager, session: DbSession) -> UserDetail:
    return user_detail(reset_mfa(session, actor=auth.user, user_id=user_id))


@router.post(
    "/{user_id}/remove-sso-link",
    summary="Remove a user's link to single sign-on",
    description=(
        "For a link to the wrong person, or after a change of identity provider. Ends their "
        "sessions. At their next single sign-on they are linked again if the provider confirms "
        "their email address. A provider that does not confirm addresses (Entra ID) cannot link "
        "this account again by itself; while single sign-on is enforced, they then cannot sign in."
    ),
    operation_id="remove_user_sso_link",
    response_model=UserDetail,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        404: {"model": ErrorResponse, "description": "No such user"},
        409: {"model": ErrorResponse, "description": "There is no link"},
    },
)
def remove_user_sso_link(user_id: str, auth: Manager, session: DbSession) -> UserDetail:
    return user_detail(remove_sso_link(session, actor=auth.user, user_id=user_id))
