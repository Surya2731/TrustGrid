"""Passkeys / FIDO2 WebAuthn registration, management, and sign-in endpoints (FND-23)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response

from trustgrid.api.deps import DbSession, require_authenticated
from trustgrid.api.routes.auth import _as_response
from trustgrid.api.schemas import (
    ErrorResponse,
    PasskeyListResponse,
    PasskeyLoginOptionsRequest,
    PasskeyLoginVerifyRequest,
    PasskeyOut,
    PasskeyRegisterVerifyRequest,
    TokenResponse,
)
from trustgrid.auth.policy import extract_client_ip
from trustgrid.auth.service import AuthContext
from trustgrid.auth.webauthn import PasskeyInfo, WebAuthnService

router = APIRouter(prefix="/auth/passkeys", tags=["auth"])
SignedIn = Annotated[AuthContext, Depends(require_authenticated())]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
}


def _out(info: PasskeyInfo) -> PasskeyOut:
    return PasskeyOut(
        id=info.id,
        credential_id=info.credential_id,
        name=info.name,
        algorithm=info.algorithm,
        sign_count=info.sign_count,
        aaguid=info.aaguid,
        transports=info.transports,
        created_at=info.created_at,
        last_used_at=info.last_used_at,
    )


@router.get(
    "",
    summary="List the signed-in user's registered passkeys",
    operation_id="list_passkeys",
    response_model=PasskeyListResponse,
    responses=_AUTH_ERRORS,
)
def list_passkeys(request: Request, auth: SignedIn, session: DbSession) -> PasskeyListResponse:
    svc = WebAuthnService(session, request.app.state.settings)
    return PasskeyListResponse(items=[_out(item) for item in svc.list_passkeys(auth.user.id)])


@router.post(
    "/register/options",
    summary="Start passkey registration and return a single-use WebAuthn challenge",
    operation_id="passkey_register_options",
    responses=_AUTH_ERRORS,
)
def passkey_register_options(
    request: Request, auth: SignedIn, session: DbSession
) -> dict[str, object]:
    svc = WebAuthnService(session, request.app.state.settings)
    return svc.begin_registration(auth.user)


@router.post(
    "/register/verify",
    status_code=201,
    summary="Verify a WebAuthn registration response and store the passkey",
    operation_id="passkey_register_verify",
    response_model=PasskeyOut,
    responses={
        **_AUTH_ERRORS,
        409: {"model": ErrorResponse, "description": "Passkey already registered"},
    },
)
def passkey_register_verify(
    body: PasskeyRegisterVerifyRequest,
    request: Request,
    auth: SignedIn,
    session: DbSession,
) -> PasskeyOut:
    svc = WebAuthnService(session, request.app.state.settings)
    info = svc.finish_registration(
        auth.user,
        name=body.name,
        credential_id=body.credential_id,
        public_key_pem=body.public_key_pem,
        algorithm=body.algorithm,
        client_data_json=body.client_data_json,
        authenticator_data=body.authenticator_data,
        transports=body.transports,
    )
    return _out(info)


@router.delete(
    "/{passkey_id}",
    status_code=204,
    summary="Remove one of the signed-in user's passkeys",
    operation_id="delete_passkey",
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "Passkey not found"}},
)
def delete_passkey(
    passkey_id: str,
    request: Request,
    auth: SignedIn,
    session: DbSession,
) -> Response:
    WebAuthnService(session, request.app.state.settings).delete_passkey(auth.user, passkey_id)
    return Response(status_code=204)


@router.post(
    "/login/options",
    summary="Start passwordless passkey sign-in and return a WebAuthn challenge",
    operation_id="passkey_login_options",
)
def passkey_login_options(
    request: Request,
    session: DbSession,
    body: PasskeyLoginOptionsRequest | None = None,
) -> dict[str, object]:
    svc = WebAuthnService(session, request.app.state.settings)
    return svc.begin_authentication(body.email if body else None)


@router.post(
    "/login/verify",
    summary="Verify a signed WebAuthn assertion and issue session tokens",
    operation_id="passkey_login_verify",
    response_model=TokenResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired passkey assertion"},
        403: {"model": ErrorResponse, "description": "Blocked by portal or IP allowlist policy"},
    },
)
def passkey_login_verify(
    body: PasskeyLoginVerifyRequest,
    request: Request,
    response: Response,
    session: DbSession,
) -> TokenResponse:
    svc = WebAuthnService(session, request.app.state.settings)
    pair = svc.finish_authentication(
        credential_id=body.credential_id,
        client_data_json=body.client_data_json,
        authenticator_data=body.authenticator_data,
        signature=body.signature,
        portal=body.portal,
        client_ip=extract_client_ip(request),
    )
    return _as_response(pair, response, request)
