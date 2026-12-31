"""Login, second step, refresh, logout, and a user's own account security (FND-04, FND-13)."""

from typing import Annotated

from fastapi import APIRouter, Cookie, Request, Response

from trustgrid.api.deps import AuthenticatedUser, AuthServiceDep
from trustgrid.api.schemas import (
    ErrorResponse,
    LoginRequest,
    LoginResponse,
    MfaCodeRequest,
    MfaEnabledResponse,
    MfaSetupResponse,
    MfaVerifyRequest,
    PasswordChangeRequest,
    RefreshRequest,
    SessionItem,
    SessionList,
    TokenResponse,
)
from trustgrid.auth.policy import extract_client_ip
from trustgrid.auth.service import MfaChallenge, TokenPair
from trustgrid.core.errors import NotFoundError, UnauthorizedError

router = APIRouter(prefix="/auth", tags=["auth"])


REFRESH_COOKIE = "tg_refresh"
REFRESH_COOKIE_PATH = "/api/v1/auth"


def _set_refresh_cookie(request: Request, response: Response, token: str) -> None:
    """The browser keeps the refresh token where scripts cannot read it: httpOnly, same-site
    strict, sent only to the auth paths, and over https only in production."""
    settings = request.app.state.settings
    response.set_cookie(
        REFRESH_COOKIE,
        token,
        max_age=settings.refresh_token_days * 86400,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        samesite="strict",
        secure=settings.env == "prod",
    )


def _clear_refresh_cookie(request: Request, response: Response) -> None:
    response.delete_cookie(
        REFRESH_COOKIE,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        samesite="strict",
        secure=request.app.state.settings.env == "prod",
    )


def _as_response(pair: TokenPair, response: Response, request: Request) -> TokenResponse:
    response.headers["Cache-Control"] = "no-store"  # tokens must never be cached
    _set_refresh_cookie(request, response, pair.refresh_token)
    return TokenResponse(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        expires_in=pair.expires_in,
    )


@router.post(
    "/login",
    summary="Log in",
    description=(
        "Returns tokens. For a user with MFA it returns `mfa_required` and a `challenge_token` "
        "instead: send that with a code to `/auth/mfa/verify` to get the tokens. With `portal`, an "
        "account that belongs to another portal is refused after its password was checked."
    ),
    operation_id="auth_login",
    response_model=LoginResponse,
    response_model_exclude_none=True,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid email or password"},
        403: {"model": ErrorResponse, "description": "This account uses another portal"},
        429: {"model": ErrorResponse, "description": "Account temporarily locked"},
    },
)
def login(
    body: LoginRequest, request: Request, response: Response, service: AuthServiceDep
) -> LoginResponse:
    result = service.login(
        body.email, body.password, body.portal, client_ip=extract_client_ip(request)
    )
    response.headers["Cache-Control"] = "no-store"
    if isinstance(result, MfaChallenge):
        return LoginResponse(
            mfa_required=True, challenge_token=result.challenge_token, expires_in=result.expires_in
        )
    return LoginResponse(**_as_response(result, response, request).model_dump())


@router.post(
    "/mfa/verify",
    summary="Finish a sign-in with an authenticator code or a recovery code",
    operation_id="auth_mfa_verify",
    response_model=TokenResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired challenge or code"},
        429: {"model": ErrorResponse, "description": "Account temporarily locked"},
    },
)
def verify_mfa(
    body: MfaVerifyRequest, request: Request, response: Response, service: AuthServiceDep
) -> TokenResponse:
    return _as_response(
        service.verify_mfa(body.challenge_token, body.code, client_ip=extract_client_ip(request)),
        response,
        request,
    )


@router.post(
    "/refresh",
    summary="Exchange a refresh token for new tokens",
    description=(
        "The refresh token comes from the body or, for a browser, from the httpOnly cookie that "
        "login sets. A new cookie replaces it."
    ),
    operation_id="auth_refresh",
    response_model=TokenResponse,
    responses={401: {"model": ErrorResponse, "description": "Invalid or expired refresh token"}},
)
def refresh(
    request: Request,
    response: Response,
    service: AuthServiceDep,
    body: RefreshRequest | None = None,
    cookie: Annotated[str | None, Cookie(alias=REFRESH_COOKIE)] = None,
) -> TokenResponse:
    token = body.refresh_token if body else cookie
    if not token:
        raise UnauthorizedError("Invalid or expired refresh token")
    try:
        return _as_response(
            service.refresh(token, client_ip=extract_client_ip(request)), response, request
        )
    except UnauthorizedError as error:
        gone = Response()  # an error response is built elsewhere, so the cookie rides on it
        _clear_refresh_cookie(request, gone)
        error.headers = {**(error.headers or {}), "Set-Cookie": gone.headers["set-cookie"]}
        raise


@router.post(
    "/logout",
    summary="End the current login session",
    operation_id="auth_logout",
    status_code=204,
    responses={401: {"model": ErrorResponse, "description": "Authentication required"}},
)
def logout(request: Request, auth: AuthenticatedUser, service: AuthServiceDep) -> Response:
    service.logout(auth.session_id)
    out = Response(status_code=204)
    _clear_refresh_cookie(request, out)
    return out


@router.post(
    "/password",
    summary="Change your own password",
    description="Ends your other sessions. A wrong current password counts toward the lockout.",
    operation_id="auth_change_password",
    status_code=204,
    responses={
        401: {"model": ErrorResponse, "description": "Wrong current password"},
        422: {"model": ErrorResponse, "description": "The new password is weak or unchanged"},
        429: {"model": ErrorResponse, "description": "Account temporarily locked"},
    },
)
def change_password(
    body: PasswordChangeRequest, auth: AuthenticatedUser, service: AuthServiceDep
) -> Response:
    service.change_password(auth, body.current_password, body.new_password)
    return Response(status_code=204)


@router.post(
    "/mfa/setup",
    summary="Start setting up an authenticator app",
    description=(
        "Returns the secret, a provisioning address for a QR code and recovery codes. This is "
        "the only time they are shown. MFA is not in force until `/auth/mfa/confirm`."
    ),
    operation_id="auth_mfa_setup",
    response_model=MfaSetupResponse,
    responses={409: {"model": ErrorResponse, "description": "MFA is already turned on"}},
)
def setup_mfa(
    auth: AuthenticatedUser, response: Response, service: AuthServiceDep
) -> MfaSetupResponse:
    setup = service.mfa.setup(auth.user)
    response.headers["Cache-Control"] = "no-store"
    return MfaSetupResponse(
        secret=setup.secret, otpauth_uri=setup.otpauth_uri, recovery_codes=setup.recovery_codes
    )


@router.post(
    "/mfa/confirm",
    summary="Turn MFA on with a code from the app",
    operation_id="auth_mfa_confirm",
    response_model=MfaEnabledResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired code"},
        409: {"model": ErrorResponse, "description": "No setup waiting, or already on"},
    },
)
def confirm_mfa(
    body: MfaCodeRequest, auth: AuthenticatedUser, service: AuthServiceDep
) -> MfaEnabledResponse:
    service.mfa.confirm(auth.user, body.code)
    return MfaEnabledResponse()


@router.get(
    "/sessions",
    summary="Your active login sessions",
    operation_id="auth_list_sessions",
    response_model=SessionList,
    responses={401: {"model": ErrorResponse, "description": "Authentication required"}},
)
def list_sessions(auth: AuthenticatedUser, service: AuthServiceDep) -> SessionList:
    return SessionList(
        items=[
            SessionItem(id=s.id, created_at=s.created_at, current=s.id == auth.session_id)
            for s in service.sessions_of(auth.user.id)
        ]
    )


@router.delete(
    "/sessions/{session_id}",
    summary="End one of your sessions",
    operation_id="auth_revoke_session",
    status_code=204,
    responses={404: {"model": ErrorResponse, "description": "No such active session of yours"}},
)
def revoke_session(session_id: str, auth: AuthenticatedUser, service: AuthServiceDep) -> Response:
    if not service.revoke_session(auth.user.id, session_id):
        raise NotFoundError("Session not found")
    return Response(status_code=204)
