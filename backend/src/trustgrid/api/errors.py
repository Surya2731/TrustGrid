"""The error envelope and the exception handlers that produce it (FND-07).

Every error response has the same shape:
    {"code": "...", "message": "...", "details": ..., "request_id": "..."}
Validation errors never echo the submitted values, and unexpected errors never reveal internals.
"""

from typing import Any, cast

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError
from starlette.exceptions import HTTPException as StarletteHTTPException

from trustgrid.core.errors import AppError, DatabaseBusyError
from trustgrid.core.request_context import get_request_id

_HTTP_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    429: "too_many_requests",
}


def error_response(
    status_code: int,
    code: str,
    message: str,
    details: object | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "code": code,
        "message": message,
        "details": details,
        "request_id": get_request_id(),
    }
    return JSONResponse(body, status_code=status_code, headers=headers)


async def _handle_app_error(_request: Request, exc: Exception) -> JSONResponse:
    error = cast(AppError, exc)  # Starlette only calls this for AppError
    return error_response(
        error.status_code, error.code, error.message, error.details, headers=error.headers
    )


def _known(location: tuple[int | str, ...]) -> list[str]:
    """Where it is. Below these two the names are the sender's own, and somebody who mixes up the
    two sides has typed a credential there: it is not repeated."""
    parts = [str(part) for part in location]
    ends = [n for n, part in enumerate(parts) if part in ("credential", "settings")]
    return parts[: ends[0] + 1] if ends else parts


async def _handle_validation_error(_request: Request, exc: Exception) -> JSONResponse:
    error = cast(RequestValidationError, exc)
    details = [
        {
            "field": ".".join(_known(item["loc"])),
            "message": item["msg"],
            "type": item["type"],
        }
        for item in error.errors()
    ]
    return error_response(422, "validation_error", "Request validation failed", details)


async def _handle_http_exception(_request: Request, exc: Exception) -> JSONResponse:
    error = cast(StarletteHTTPException, exc)
    code = _HTTP_CODES.get(error.status_code, "http_error")
    message = error.detail if isinstance(error.detail, str) else "Request failed"
    return error_response(error.status_code, code, message, headers=dict(error.headers or {}))


async def _handle_database_error(_request: Request, exc: Exception) -> JSONResponse:
    """Somebody else has been writing for longer than we wait: nothing was changed, and a moment
    later it works. Everything else the database says is an unexpected error like any other."""
    if "database is locked" not in str(cast(OperationalError, exc).orig):
        raise exc
    busy = DatabaseBusyError("The database is busy with other work. Try again in a moment.")
    return error_response(busy.status_code, busy.code, busy.message, headers={"Retry-After": "5"})


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(OperationalError, _handle_database_error)
    app.add_exception_handler(AppError, _handle_app_error)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(StarletteHTTPException, _handle_http_exception)
