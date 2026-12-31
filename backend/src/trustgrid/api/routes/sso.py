"""Single sign-on through OpenID Connect (FND-16)."""

import threading
from typing import Annotated, Any

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import RedirectResponse

from trustgrid.api.deps import DbSession
from trustgrid.api.routes.auth import _as_response
from trustgrid.api.schemas import ErrorResponse, LoginResponse
from trustgrid.api.schemas_platform import SsoInfo
from trustgrid.auth.service import MfaChallenge
from trustgrid.auth.sso import FLOW_SECONDS, SsoAccounts, SsoSignIn
from trustgrid.auth.sso_errors import SsoOffError
from trustgrid.core.errors import AppError

SSO_COOKIE = "tg_sso"
SSO_COOKIE_PATH = "/api/v1/auth/sso"
_making = threading.Lock()

router = APIRouter(prefix="/auth/sso", tags=["auth"])
_REFUSED: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorResponse, "description": "The sign-in was not started here, or is old"},
    403: {"model": ErrorResponse, "description": "No access: no group of theirs has a role"},
    409: {"model": ErrorResponse, "description": "Single sign-on is switched off"},
    503: {"model": ErrorResponse, "description": "The identity provider does not answer"},
}


def _sign_in(request: Request) -> SsoSignIn:
    """The app's one SsoSignIn, made when first needed: most installations never need it."""
    state = request.app.state
    if not state.settings.sso_enabled:
        raise SsoOffError
    with _making:
        found: SsoSignIn | None = getattr(state, "sso", None)
        if found is None:
            found = state.sso = SsoSignIn(state.settings)
    return found


def _forget_flow(request: Request, response: Response) -> None:
    response.delete_cookie(
        SSO_COOKIE,
        path=SSO_COOKIE_PATH,
        httponly=True,
        samesite="strict",
        secure=request.app.state.settings.env == "prod",
    )


@router.get(
    "",
    summary="Whether single sign-on is on",
    operation_id="sso_info",
    response_model=SsoInfo,
)
def sso_info(request: Request) -> SsoInfo:
    settings = request.app.state.settings
    return SsoInfo(
        enabled=settings.sso_enabled,
        label=settings.sso_label,
        enforced=settings.sso_enabled and settings.sso_enforced,
    )


@router.get(
    "/login",
    status_code=302,
    summary="Go to the identity provider",
    operation_id="sso_login",
    response_class=RedirectResponse,
    responses=_REFUSED,
)
def sso_login(request: Request) -> RedirectResponse:
    url, sealed = _sign_in(request).start()
    answer = RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})
    answer.set_cookie(
        SSO_COOKIE,
        sealed,
        max_age=FLOW_SECONDS,
        path=SSO_COOKIE_PATH,
        httponly=True,
        # The provider returns to the web app, whose page then calls us from this same site, so
        # the strictest setting works and no other site can make a browser finish a sign-in.
        samesite="strict",
        secure=request.app.state.settings.env == "prod",
    )
    return answer


@router.get(
    "/callback",
    summary="Finish the sign-in",
    description="The web app's own page receives the redirect from the provider and calls this.",
    operation_id="sso_callback",
    response_model=LoginResponse,
    responses=_REFUSED,
)
def sso_callback(
    request: Request,
    response: Response,
    session: DbSession,
    code: Annotated[str | None, Query(max_length=4096)] = None,
    state: Annotated[str | None, Query(max_length=512)] = None,
    error: Annotated[str | None, Query(max_length=200)] = None,
) -> LoginResponse:
    sign_in = _sign_in(request)
    flow = sign_in.take(request.cookies.get(SSO_COOKIE), state)
    try:
        person = sign_in.identify(flow, code, error)
        result = SsoAccounts(session, request.app.state.settings).sign_in(person)
    except AppError as problem:
        gone = Response()  # an error response is built elsewhere, so the cookie rides on it
        _forget_flow(request, gone)
        problem.headers = {**(problem.headers or {}), "Set-Cookie": gone.headers["set-cookie"]}
        raise
    _forget_flow(request, response)
    response.headers["Cache-Control"] = "no-store"
    if isinstance(result, MfaChallenge):
        return LoginResponse(
            mfa_required=True, challenge_token=result.challenge_token, expires_in=result.expires_in
        )
    return LoginResponse(**_as_response(result, response, request).model_dump())
