"""Per-request correlation ID (FND-07).

The ID is carried in a ContextVar so every log line written while handling a request,
and every error response, can include it without passing it around.
"""

import re
from contextvars import ContextVar
from uuid import uuid4

request_id_var: ContextVar[str] = ContextVar("request_id", default="")

_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def new_request_id() -> str:
    return uuid4().hex


def sanitize_request_id(candidate: str | None) -> str:
    """Keep a client-supplied ID only if it is short and made of safe characters.

    Anything else is replaced, so a hostile header can never end up in logs or responses.
    """
    if candidate is not None and _SAFE_ID.match(candidate):
        return candidate
    return new_request_id()


def get_request_id() -> str:
    return request_id_var.get() or "unknown"
