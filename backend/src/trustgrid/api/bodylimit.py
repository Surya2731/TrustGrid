"""No request may be larger than it needs to be (PLT-05).

A JSON body is read into memory whole, and before anybody is asked who they are, so without a limit
a stranger could fill the memory of the server. Routes that take files read them in pieces, each
with a limit of its own: `read_limited` lifts this one for its request.
"""

from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_BODY_BYTES = 1024 * 1024
OWN_LIMIT = "trustgrid.body_has_own_limit"


class BodyLimitMiddleware:
    """Add it first, so that it is inside everything: the refusal is then answered, logged and
    given its headers like any other."""

    def __init__(self, app: ASGIApp, *, limit: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self._limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        lifted: list[bool] = []  # a list, because the router may hand on a copy of the scope
        scope[OWN_LIMIT] = lifted
        announced = dict(scope["headers"]).get(b"content-length", b"")
        too_long = announced.isdigit() and int(announced) > self._limit
        read = 0

        async def receive_limited() -> Message:
            nonlocal read
            if lifted:
                return await receive()
            if too_long:
                raise self._refusal()
            message = await receive()
            read += len(message.get("body", b""))
            if read > self._limit:
                raise self._refusal()
            return message

        await self.app(scope, receive_limited, send)

    def _refusal(self) -> HTTPException:
        return HTTPException(413, f"The request is larger than the {self._limit} byte limit")
