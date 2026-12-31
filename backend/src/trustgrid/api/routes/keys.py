"""Key management endpoints: inspect metadata, rotate DEKs, rewrap under a new KEK (FND-21).

Raw or wrapped key material is never returned by any endpoint.
"""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import write_lock
from trustgrid.api.schemas import (
    ErrorResponse,
    KeyListResponse,
    KeyMetadataOut,
    KeyRewrapResponse,
    KeyRotateRequest,
    KeyRotateResponse,
)
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.crypto.manager import KeyManager, KeyMetadata, KeyPurpose
from trustgrid.db.tenancy import scope_session

router = APIRouter(prefix="/keys", tags=["keys"])
Manager = Annotated[AuthContext, Depends(require_permission(Permission.SETTINGS_MANAGE))]

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Administrator role required"},
}


def _out(meta: KeyMetadata) -> KeyMetadataOut:
    return KeyMetadataOut(
        id=meta.id,
        version=meta.version,
        purpose=meta.purpose,
        status=meta.status,
        provider=meta.provider,
        kek_ref=meta.kek_ref,
        created_at=meta.created_at,
        rotated_at=meta.rotated_at,
        created_by=meta.created_by,
    )


@router.get(
    "",
    summary="List managed encryption key metadata",
    description="Returns versions, statuses, and KEK references. Never exposes key bytes.",
    operation_id="list_encryption_keys",
    response_model=KeyListResponse,
    responses=_ERRORS,
)
def list_keys(
    request: Request,
    _: Manager,
    session: DbSession,
    purpose: Annotated[KeyPurpose | None, Query()] = None,
) -> KeyListResponse:
    scope_session(session, None)
    mgr = KeyManager(request.app.state.settings)
    return KeyListResponse(
        provider=mgr.provider.provider_name,
        active_kek_ref=mgr.provider.active_key_ref(),
        items=[_out(item) for item in mgr.list_keys(session, purpose=purpose)],
    )


@router.post(
    "/rotate",
    summary="Rotate the active data encryption key",
    description=(
        "Creates a new active DEK wrapped by the configured KMS/Vault/local KEK, moves the "
        "previous key to decrypt_only, and optionally re-encrypts all stored secrets in place."
    ),
    operation_id="rotate_encryption_key",
    response_model=KeyRotateResponse,
    responses=_ERRORS,
)
def rotate_key(
    request: Request,
    auth: Manager,
    session: DbSession,
    body: KeyRotateRequest | None = None,
) -> KeyRotateResponse:
    scope_session(session, None)
    req = body or KeyRotateRequest()
    mgr = KeyManager(request.app.state.settings)
    with write_lock(session):
        res = mgr.rotate_key(
            session,
            req.purpose,
            reencrypt=req.reencrypt,
            actor_email=auth.user.email,
        )
        session.commit()
    return KeyRotateResponse(
        purpose=res.purpose,
        previous_version=res.previous_version,
        new_version=res.new_version,
        provider=res.provider,
        kek_ref=res.kek_ref,
        mfa_reencrypted=res.mfa_reencrypted,
        collectors_reencrypted=res.collectors_reencrypted,
        live_connections_reencrypted=res.live_connections_reencrypted,
    )


@router.post(
    "/rewrap",
    summary="Re-wrap all DEKs under the active KEK",
    operation_id="rewrap_encryption_keys",
    response_model=KeyRewrapResponse,
    responses=_ERRORS,
)
def rewrap_keys(
    request: Request,
    _: Manager,
    session: DbSession,
) -> KeyRewrapResponse:
    scope_session(session, None)
    mgr = KeyManager(request.app.state.settings)
    with write_lock(session):
        count = mgr.rewrap_keys(session)
        session.commit()
    return KeyRewrapResponse(
        provider=mgr.provider.provider_name,
        kek_ref=mgr.provider.active_key_ref(),
        keys_rewrapped=count,
    )
