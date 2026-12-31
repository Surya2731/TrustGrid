"""Read an upload body in pieces so an oversize one is stopped early (FND-09, TEL-02)."""

from fastapi import Request

from trustgrid.api.bodylimit import OWN_LIMIT
from trustgrid.core.errors import PayloadTooLargeError


async def read_limited(request: Request, limit: int) -> bytes:
    request.scope.get(OWN_LIMIT, []).append(True)  # `limit` counts here, not the general one
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise PayloadTooLargeError(limit)
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise PayloadTooLargeError(limit)
        chunks.append(chunk)
    return b"".join(chunks)
