"""Request context middleware (FND-07).

For every HTTP request: set the correlation ID (reusing a safe client-supplied X-Request-ID),
add it to the response, log one access line, and turn any unhandled exception into a generic
500 envelope while logging the full traceback. The query string is deliberately never logged.
"""

import time

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from trustgrid.api.errors import error_response
from trustgrid.core.logging import get_logger
from trustgrid.core.request_context import request_id_var, sanitize_request_id

log = get_logger("trustgrid.http")


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = sanitize_request_id(Headers(scope=scope).get("x-request-id"))
        token = request_id_var.set(request_id)
        started = time.perf_counter()
        status = 500
        response_started = False

        async def send_with_id(message: Message) -> None:
            nonlocal status, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status = message["status"]
                MutableHeaders(scope=message)["X-Request-ID"] = request_id
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        except Exception:
            log.exception("unhandled_error", method=scope["method"], path=scope["path"])
            if response_started:
                # Too late to change the response; the error is logged above.
                pass
            else:
                response = error_response(500, "internal_error", "An unexpected error occurred")
                await response(scope, receive, send_with_id)
        finally:
            log.info(
                "request_completed",
                method=scope["method"],
                path=scope["path"],
                status=status,
                duration_ms=round((time.perf_counter() - started) * 1000, 1),
            )
            request_id_var.reset(token)
