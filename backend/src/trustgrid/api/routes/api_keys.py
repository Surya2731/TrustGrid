"""Scoped, expiring API key management and verification endpoints (FND-27)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    ApiKeyCreatedResponse,
    ApiKeyCreateRequest,
    ApiKeyListResponse,
    ApiKeyOut,
    ApiKeyRotateRequest,
    ApiKeyVerifyResponse,
    ErrorResponse,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.api_keys import (
    ApiKeyInfo,
    authenticate_api_key,
    create_api_key,
    extract_api_key_from_request,
    list_api_keys,
    revoke_api_key,
    rotate_api_key,
)
from trustgrid.auth.permissions import Permission
from trustgrid.auth.policy import extract_client_ip
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.tenancy import current_organization, scope_session
from trustgrid.guided import ORGANIZATION_ID as GUIDED_DEMO
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID

router = APIRouter(prefix="/api-keys", tags=["api-keys"])
Manager = Annotated[AuthContext, Depends(require_permission(Permission.SETTINGS_MANAGE))]

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Administrator role required"},
}


def _resolve_org(session: Session) -> str:
    scoped = current_organization(session)
    if scoped is not None:
        return scoped
    orgs = [oid for oid in OrganizationRepository(session).ids(limit=3) if oid != GUIDED_DEMO]
    if len(orgs) == 1:
        scope_session(session, orgs[0])
        return orgs[0]
    if not orgs:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        return DEFAULT_ORGANIZATION_ID
    raise InvalidRequestError(
        "There is more than one organization: name the one to use with the X-Organization header"
    )


def _out(info: ApiKeyInfo) -> ApiKeyOut:
    return ApiKeyOut(
        id=info.id,
        organization_id=info.organization_id,
        name=info.name,
        prefix=info.prefix,
        scopes=info.scopes,
        allowed_sources=info.allowed_sources,
        ip_allowlist=info.ip_allowlist,
        expires_at=info.expires_at,
        revoked_at=info.revoked_at,
        last_used_at=info.last_used_at,
        use_count=info.use_count,
        created_by=info.created_by,
        created_at=info.created_at,
    )


@router.get(
    "/verify",
    summary="Verify a scoped API key and inspect its scopes and expiry",
    operation_id="verify_api_key",
    response_model=ApiKeyVerifyResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Missing, expired, or revoked API key"},
        403: {"model": ErrorResponse, "description": "Blocked by IP allowlist policy"},
    },
)
def verify_key(request: Request, session: DbSession) -> ApiKeyVerifyResponse:
    raw = extract_api_key_from_request(request)
    ctx = authenticate_api_key(session, raw, client_ip=extract_client_ip(request))
    session.commit()
    return ApiKeyVerifyResponse(
        key_id=ctx.key_id,
        organization_id=ctx.organization_id,
        name=ctx.name,
        prefix=ctx.prefix,
        scopes=sorted(ctx.scopes),
        allowed_sources=sorted(ctx.allowed_sources),
        expires_at=ctx.expires_at,
    )


@router.get(
    "",
    summary="List scoped API keys (metadata and prefix only, never secrets)",
    operation_id="list_api_keys",
    response_model=ApiKeyListResponse,
    responses=_ERRORS,
)
def list_keys(_auth: Manager, session: DbSession) -> ApiKeyListResponse:
    items = list_api_keys(session, current_organization(session))
    return ApiKeyListResponse(items=[_out(item) for item in items])


@router.post(
    "",
    status_code=201,
    summary="Create a scoped, expiring API key (shown once)",
    operation_id="create_api_key",
    response_model=ApiKeyCreatedResponse,
    responses=_ERRORS,
)
def create_key(
    body: ApiKeyCreateRequest,
    response: Response,
    auth: Manager,
    session: DbSession,
) -> ApiKeyCreatedResponse:
    org_id = _resolve_org(session)
    info, raw = create_api_key(
        session,
        org_id,
        name=body.name,
        scopes=body.scopes,
        expires_in_days=body.expires_in_days,
        allowed_sources=body.allowed_sources,
        ip_allowlist=body.ip_allowlist,
        created_by=auth.user.email,
    )
    record(
        session,
        "api_key.created",
        target_type="api_key",
        target_id=info.id,
        after={
            "name": info.name,
            "prefix": info.prefix,
            "scopes": info.scopes,
            "allowed_sources": info.allowed_sources,
            "expires_at": info.expires_at.isoformat(),
        },
        organization_id=org_id,
    )
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    return ApiKeyCreatedResponse(**_out(info).model_dump(), api_key=raw)


@router.post(
    "/{key_id}/rotate",
    summary="Atomically revoke an API key and issue a replacement with identical scopes",
    operation_id="rotate_api_key",
    response_model=ApiKeyCreatedResponse,
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "API key not found"}},
)
def rotate_key(
    key_id: str,
    response: Response,
    auth: Manager,
    session: DbSession,
    body: ApiKeyRotateRequest | None = None,
) -> ApiKeyCreatedResponse:
    old, new, raw = rotate_api_key(
        session,
        key_id,
        organization_id=current_organization(session),
        expires_in_days=body.expires_in_days if body else None,
        rotated_by=auth.user.email,
    )
    record(
        session,
        "api_key.rotated",
        target_type="api_key",
        target_id=new.id,
        before={"previous_id": old.id, "prefix": old.prefix},
        after={
            "prefix": new.prefix,
            "scopes": new.scopes,
            "expires_at": new.expires_at.isoformat(),
        },
        organization_id=new.organization_id,
    )
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    return ApiKeyCreatedResponse(**_out(new).model_dump(), api_key=raw)


@router.delete(
    "/{key_id}",
    status_code=204,
    summary="Revoke a scoped API key immediately",
    operation_id="revoke_api_key",
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "API key not found"}},
)
def revoke_key(key_id: str, _auth: Manager, session: DbSession) -> Response:
    info = revoke_api_key(session, key_id, organization_id=current_organization(session))
    record(
        session,
        "api_key.revoked",
        target_type="api_key",
        target_id=info.id,
        after={"name": info.name, "prefix": info.prefix},
        organization_id=info.organization_id,
    )
    session.commit()
    return Response(status_code=204)
