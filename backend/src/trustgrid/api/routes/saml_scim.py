"""SAML 2.0 Service Provider and SCIM 2.0 directory provisioning routes (FND-22)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.routes.auth import _as_response
from trustgrid.api.schemas import (
    ErrorResponse,
    LoginResponse,
    SamlAcsRequest,
    SamlProviderResponse,
    SamlProviderUpdate,
    SamlStartResponse,
    ScimPatchRequest,
    ScimTokenCreate,
    ScimTokenCreatedResponse,
    ScimTokenListResponse,
    ScimTokenOut,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.policy import extract_client_ip
from trustgrid.auth.saml import (
    SamlProviderConfig,
    SamlService,
    build_authn_request_url,
    build_sp_metadata,
)
from trustgrid.auth.scim import (
    ScimAuthContext,
    ScimTokenInfo,
    authenticate_scim_token,
    create_scim_token,
    list_scim_tokens,
    revoke_scim_token,
    scim_create_user,
    scim_delete_user,
    scim_get_user,
    scim_list_users,
    scim_patch_user,
    scim_replace_user,
)
from trustgrid.auth.service import AuthContext, MfaChallenge
from trustgrid.core.errors import NotFoundError, UnauthorizedError
from trustgrid.db.organization_repository import OrganizationRepository

org_router = APIRouter(prefix="/organizations", tags=["organizations"])
saml_router = APIRouter(prefix="/auth/saml", tags=["auth"])
scim_router = APIRouter(prefix="/scim/v2", tags=["scim"])

Reader = Annotated[AuthContext, Depends(require_permission(Permission.ORGANIZATIONS_READ))]
Manager = Annotated[AuthContext, Depends(require_permission(Permission.ORGANIZATIONS_MANAGE))]
_scim_bearer = HTTPBearer(auto_error=False)

_ADMIN_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
    404: {"model": ErrorResponse, "description": "Not found"},
}
_SCIM_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Valid organization SCIM bearer token required"},
    404: {"model": ErrorResponse, "description": "User not found in this organization"},
}


def _require_scim(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_scim_bearer)],
    session: DbSession,
) -> ScimAuthContext:
    if credentials is None:
        raise UnauthorizedError("SCIM bearer token required")
    return authenticate_scim_token(session, credentials.credentials)


ScimCtx = Annotated[ScimAuthContext, Depends(_require_scim)]


def _saml_out(cfg: SamlProviderConfig) -> SamlProviderResponse:
    return SamlProviderResponse(
        id=cfg.id,
        organization_id=cfg.organization_id,
        entity_id=cfg.entity_id,
        sso_url=cfg.sso_url,
        sp_entity_id=cfg.sp_entity_id,
        acs_url=cfg.acs_url,
        attribute_email=cfg.attribute_email,
        attribute_groups=cfg.attribute_groups,
        role_map=cfg.role_map,
        enabled=cfg.enabled,
        has_certificate=bool(cfg.idp_cert_pem),
        created_at=cfg.created_at,
        updated_at=cfg.updated_at,
    )


def _token_out(info: ScimTokenInfo) -> ScimTokenOut:
    return ScimTokenOut(
        id=info.id,
        organization_id=info.organization_id,
        name=info.name,
        enabled=info.enabled,
        last_used_at=info.last_used_at,
        created_by=info.created_by,
        created_at=info.created_at,
    )


# --- Organization SAML & SCIM admin configuration ---


@org_router.get(
    "/{organization_id}/saml",
    summary="Read an organization's SAML 2.0 configuration",
    operation_id="get_organization_saml",
    response_model=SamlProviderResponse,
    responses=_ADMIN_ERRORS,
)
def get_organization_saml(
    organization_id: str, request: Request, _auth: Reader, session: DbSession
) -> SamlProviderResponse:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    cfg = SamlService(session, request.app.state.settings).get_provider(organization_id)
    if cfg is None:
        raise NotFoundError("SAML provider not configured for this organization")
    return _saml_out(cfg)


@org_router.put(
    "/{organization_id}/saml",
    summary="Configure SAML 2.0 single sign-on for an organization",
    operation_id="upsert_organization_saml",
    response_model=SamlProviderResponse,
    responses=_ADMIN_ERRORS,
)
def upsert_organization_saml(
    organization_id: str,
    body: SamlProviderUpdate,
    request: Request,
    _auth: Manager,
    session: DbSession,
) -> SamlProviderResponse:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    svc = SamlService(session, request.app.state.settings)
    cfg = svc.upsert_provider(
        organization_id,
        entity_id=body.entity_id,
        sso_url=body.sso_url,
        idp_cert_pem=body.idp_cert_pem,
        sp_entity_id=body.sp_entity_id,
        acs_url=body.acs_url,
        attribute_email=body.attribute_email,
        attribute_groups=body.attribute_groups,
        role_map=body.role_map,
        enabled=body.enabled,
    )
    record(
        session,
        "saml.provider_updated",
        target_type="saml_provider",
        target_id=cfg.id,
        after={"entity_id": cfg.entity_id, "enabled": cfg.enabled},
        organization_id=organization_id,
    )
    session.commit()
    return _saml_out(cfg)


@org_router.get(
    "/{organization_id}/scim-tokens",
    summary="List SCIM 2.0 directory sync tokens for an organization",
    operation_id="list_organization_scim_tokens",
    response_model=ScimTokenListResponse,
    responses=_ADMIN_ERRORS,
)
def list_organization_scim_tokens(
    organization_id: str, _auth: Manager, session: DbSession
) -> ScimTokenListResponse:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    return ScimTokenListResponse(
        items=[_token_out(t) for t in list_scim_tokens(session, organization_id)]
    )


@org_router.post(
    "/{organization_id}/scim-tokens",
    status_code=201,
    summary="Create a SCIM 2.0 bearer token for an organization (shown once)",
    operation_id="create_organization_scim_token",
    response_model=ScimTokenCreatedResponse,
    responses=_ADMIN_ERRORS,
)
def create_organization_scim_token(
    organization_id: str,
    body: ScimTokenCreate,
    response: Response,
    auth: Manager,
    session: DbSession,
) -> ScimTokenCreatedResponse:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    info, raw = create_scim_token(session, organization_id, body.name, created_by=auth.user.email)
    record(
        session,
        "scim.token_created",
        target_type="scim_token",
        target_id=info.id,
        after={"name": info.name, "enabled": True},
        organization_id=organization_id,
    )
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    return ScimTokenCreatedResponse(**_token_out(info).model_dump(), token=raw)


@org_router.delete(
    "/{organization_id}/scim-tokens/{token_id}",
    status_code=204,
    summary="Revoke a SCIM 2.0 bearer token",
    operation_id="revoke_organization_scim_token",
    responses=_ADMIN_ERRORS,
)
def revoke_organization_scim_token(
    organization_id: str,
    token_id: str,
    _auth: Manager,
    session: DbSession,
) -> Response:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    info = revoke_scim_token(session, organization_id, token_id)
    record(
        session,
        "scim.token_revoked",
        target_type="scim_token",
        target_id=info.id,
        after={"name": info.name, "enabled": False},
        organization_id=organization_id,
    )
    session.commit()
    return Response(status_code=204)


# --- Public SAML 2.0 Service Provider endpoints ---


@saml_router.get(
    "/{organization_id}/metadata",
    summary="Download SAML 2.0 Service Provider XML metadata for an organization",
    operation_id="saml_sp_metadata",
    responses={404: {"model": ErrorResponse, "description": "SAML not configured"}},
)
def saml_sp_metadata(organization_id: str, request: Request, session: DbSession) -> Response:
    cfg = SamlService(session, request.app.state.settings).get_provider(organization_id)
    if cfg is None or not cfg.enabled:
        raise NotFoundError("SAML provider not enabled for this organization")
    return Response(content=build_sp_metadata(cfg), media_type="application/samlmetadata+xml")


@saml_router.get(
    "/{organization_id}/start",
    summary="Build a SAML 2.0 AuthnRequest redirect URL for an organization",
    operation_id="saml_start",
    response_model=SamlStartResponse,
    responses={404: {"model": ErrorResponse, "description": "SAML not configured"}},
)
def saml_start(
    organization_id: str,
    request: Request,
    session: DbSession,
    relay_state: Annotated[str | None, Query(max_length=256)] = None,
) -> SamlStartResponse:
    cfg = SamlService(session, request.app.state.settings).get_provider(organization_id)
    if cfg is None or not cfg.enabled:
        raise NotFoundError("SAML provider not enabled for this organization")
    return SamlStartResponse(redirect_url=build_authn_request_url(cfg, relay_state=relay_state))


@saml_router.post(
    "/{organization_id}/acs",
    summary="SAML 2.0 Assertion Consumer Service: verify signed assertion and issue tokens",
    operation_id="saml_acs",
    response_model=LoginResponse,
    response_model_exclude_none=True,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or replayed SAML assertion"},
        403: {"model": ErrorResponse, "description": "Blocked by organization IP policy"},
        404: {"model": ErrorResponse, "description": "Organization not found"},
    },
)
def saml_acs(
    organization_id: str,
    body: SamlAcsRequest,
    request: Request,
    response: Response,
    session: DbSession,
) -> LoginResponse:
    svc = SamlService(session, request.app.state.settings)
    result = svc.process_acs_response(
        organization_id,
        body.saml_response,
        client_ip=extract_client_ip(request),
    )
    response.headers["Cache-Control"] = "no-store"
    if isinstance(result, MfaChallenge):
        return LoginResponse(
            mfa_required=True, challenge_token=result.challenge_token, expires_in=result.expires_in
        )
    return LoginResponse(**_as_response(result, response, request).model_dump())


# --- SCIM 2.0 Directory Provisioning endpoints (authenticated by org-scoped SCIM bearer token) ---


@scim_router.get(
    "/Users",
    summary="List or filter users in the SCIM token's organization (RFC 7644)",
    operation_id="scim_list_users",
    responses=_SCIM_ERRORS,
)
def scim_users_list(
    ctx: ScimCtx,
    session: DbSession,
    filter_expr: Annotated[str | None, Query(alias="filter", max_length=256)] = None,
    start_index: Annotated[int, Query(alias="startIndex", ge=1)] = 1,
    count: Annotated[int, Query(ge=1, le=200)] = 100,
) -> dict[str, Any]:
    return scim_list_users(
        session, ctx, filter_expr=filter_expr, start_index=start_index, count=count
    )


@scim_router.post(
    "/Users",
    status_code=201,
    summary="Provision a user via SCIM 2.0 (RFC 7644)",
    operation_id="scim_create_user",
    responses={**_SCIM_ERRORS, 409: {"model": ErrorResponse, "description": "Email taken"}},
)
def scim_users_create(body: dict[str, Any], ctx: ScimCtx, session: DbSession) -> dict[str, Any]:
    return scim_create_user(session, ctx, body)


@scim_router.get(
    "/Users/{user_id}",
    summary="Get one user via SCIM 2.0 (RFC 7644)",
    operation_id="scim_get_user",
    responses=_SCIM_ERRORS,
)
def scim_users_get(user_id: str, ctx: ScimCtx, session: DbSession) -> dict[str, Any]:
    return scim_get_user(session, ctx, user_id)


@scim_router.put(
    "/Users/{user_id}",
    summary="Replace a user via SCIM 2.0 (deactivating immediately revokes sessions)",
    operation_id="scim_replace_user",
    responses=_SCIM_ERRORS,
)
def scim_users_replace(
    user_id: str, body: dict[str, Any], ctx: ScimCtx, session: DbSession
) -> dict[str, Any]:
    return scim_replace_user(session, ctx, user_id, body)


@scim_router.patch(
    "/Users/{user_id}",
    summary="Patch a user via SCIM 2.0 Operations (deactivating immediately revokes sessions)",
    operation_id="scim_patch_user",
    responses=_SCIM_ERRORS,
)
def scim_users_patch(
    user_id: str, body: ScimPatchRequest, ctx: ScimCtx, session: DbSession
) -> dict[str, Any]:
    return scim_patch_user(session, ctx, user_id, body.Operations)


@scim_router.delete(
    "/Users/{user_id}",
    status_code=204,
    summary="Deprovision a user via SCIM 2.0 (deactivates account and revokes all sessions)",
    operation_id="scim_delete_user",
    responses=_SCIM_ERRORS,
)
def scim_users_delete(user_id: str, ctx: ScimCtx, session: DbSession) -> Response:
    scim_delete_user(session, ctx, user_id)
    return Response(status_code=204)
