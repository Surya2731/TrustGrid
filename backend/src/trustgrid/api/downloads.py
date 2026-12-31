"""Files that are heavy to make: a few at a time, the others are asked to come back
(RSP-09, UI-11). Without a limit a handful of them takes every database connection, or all the
memory, and nobody else gets an answer. It covers one server process, like the locks beside it."""

import os
import threading
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import IO

from fastapi.responses import StreamingResponse
from starlette.types import Receive, Scope, Send

from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import AppError
from trustgrid.reporting.files import pieces


class TooBusyError(AppError):
    status_code = 503
    code = "too_busy"

    def __init__(self, what: str, wait_seconds: int) -> None:
        super().__init__(
            f"Too many {what} are being made. Try again in a moment.",
            headers={"Retry-After": str(wait_seconds)},
        )


class Slots:
    """At most `total` at once, and at most `each` of one owner, so that nobody can use up
    everybody's. A place is for making a file, never for sending it: a client that does not read
    its answer can keep the connection open for as long as it likes."""

    def __init__(self, what: str, *, total: int, each: int, wait_seconds: int) -> None:
        self._what, self._total, self._each = what, total, each
        self._wait_seconds = wait_seconds
        self._held: Counter[str] = Counter()
        self._lock = threading.Lock()

    @property
    def in_use(self) -> int:
        with self._lock:
            return self._held.total()

    @contextmanager
    def take(self, auth: AuthContext) -> Iterator[None]:
        """For the caller's organization; the platform's staff belong to none and count alone."""
        owner = auth.user.organization_id or auth.user.id
        with self._lock:
            if self._held.total() >= self._total or self._held[owner] >= self._each:
                raise TooBusyError(self._what, self._wait_seconds)
            self._held[owner] += 1
        try:
            yield
        finally:
            with self._lock:
                self._held[owner] -= 1
                if not self._held[owner]:
                    del self._held[owner]


# Both together stay below the 15 connections a database pool gives out.
PDFS = Slots("PDF reports", total=4, each=2, wait_seconds=10)  # one is made, the others wait
EXPORTS = Slots("exports", total=6, each=2, wait_seconds=5)


class FileResponseOnce(StreamingResponse):
    """Sends a temporary file, and closes it however that ends: sent, or broken off."""

    def __init__(self, file: IO[bytes], *, media_type: str, headers: Mapping[str, str]) -> None:
        length = file.seek(0, os.SEEK_END)  # so that a client can tell when a piece is missing
        file.seek(0)
        super().__init__(
            pieces(file),
            media_type=media_type,
            headers={**headers, "Content-Length": str(length)},
        )
        self._file = file

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._file.close()
