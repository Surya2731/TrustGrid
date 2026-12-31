"""One https request to a real system, and the rules every one of them must pass.

`send` is the only function in this package that opens a connection. It checks certificates, follows
no redirect (that could carry the credential to another host), and has a time and a size limit.
Tests put a stand-in in its place.

`Line` is what the systems use. It knows which hosts belong to the system, looks at the switches
before every request, tries again only when it reads, and on a line that is for reading refuses to
change anything.
"""

import http.client
import socket
import ssl
import threading
import time
from collections.abc import Callable, Collection
from contextlib import suppress
from urllib.parse import urlsplit

from trustgrid.collect.http import HttpRequest, HttpResponse
from trustgrid.response.live.errors import (
    BusyError,
    LiveError,
    NotYetError,
    UnknownError,
    UnreachableError,
)

TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 1024 * 1024
ATTEMPTS = 3
USER_AGENT = "TRUSTGRID"
_CHUNK = 64 * 1024
# What a system says when it did not do it. Any other 4xx, such as 408, can come from something in
# between after the request went through.
CLEAR_NO = frozenset({400, 401, 403, 404, 405, 406, 409, 410, 411, 412, 413, 414, 415, 422, 423})

Send = Callable[[HttpRequest, float], HttpResponse]  # with the seconds it may take


def _nothing() -> None:
    return


def send(request: HttpRequest, seconds: float) -> HttpResponse:
    """Raises LiveError when nothing was sent, and UnknownError when it was and no answer came. The
    words go on after the name of the system."""
    parts = urlsplit(request.url)
    end = time.monotonic() + seconds
    connection = http.client.HTTPSConnection(
        parts.hostname or "", 443, timeout=seconds, context=ssl.create_default_context()
    )
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    # A socket's own limit is for each wait. This one is for all of it: an answer that comes a
    # letter at a time must not hold the run up. It holds the sockets itself, because http.client
    # lets go of its own as soon as the answer says that the connection ends with it.
    opened: list[socket.socket] = []
    connection._create_connection = _within(end, opened)  # type: ignore[attr-defined]
    cut = threading.Timer(seconds, _hang_up, [opened])
    cut.daemon = True
    cut.start()
    try:
        try:
            connection.connect()
            opened.append(connection.sock)
            # A connection that breaks is an error, not the end of the answer: half of one would
            # look whole.
            connection.sock.suppress_ragged_eofs = False  # type: ignore[union-attr]
            if time.monotonic() >= end:  # too late to send anything
                raise TimeoutError
        except ssl.SSLCertVerificationError:
            raise LiveError("has a certificate that could not be verified") from None
        except (OSError, http.client.HTTPException):
            raise UnreachableError("could not be reached") from None
        try:
            connection.request(request.method, target, body=request.body, headers=request.headers)
            answer = connection.getresponse()
            body = b""
            while chunk := answer.read(_CHUNK):
                body += chunk
                if len(body) > MAX_RESPONSE_BYTES:
                    raise UnknownError("answered with too much")
            if time.monotonic() >= end:  # it was cut off: this may be a part of the answer
                raise UnknownError("answered too slowly")
        except (OSError, http.client.HTTPException):
            raise UnknownError("did not answer") from None
        headers = {name.lower(): value for name, value in answer.getheaders()}
        return HttpResponse(answer.status, headers, body)
    finally:
        cut.cancel()
        connection.close()
        for one in opened:
            one.close()


def _within(end: float, opened: list[socket.socket]) -> Callable[..., socket.socket]:
    """How to connect: every address of the host in turn, all of them until `end` together."""

    def connect(address: tuple[str, int], *_: object) -> socket.socket:
        problem: OSError = OSError("the host has no address")
        for family, kind, protocol, _name, where in socket.getaddrinfo(
            *address, type=socket.SOCK_STREAM
        ):
            if (left := end - time.monotonic()) <= 0:
                raise TimeoutError
            one = socket.socket(family, kind, protocol)
            try:
                one.settimeout(left)
                one.connect(where)
                opened.append(one.dup())  # TLS takes the other one over
                return one
            except OSError as error:
                one.close()
                problem = error
        raise problem

    return connect


def _hang_up(opened: list[socket.socket]) -> None:
    for one in list(opened):
        with suppress(OSError):
            one.shutdown(socket.SHUT_RDWR)


def no_network(_request: HttpRequest, _seconds: float) -> HttpResponse:
    """In place of `send` when TRUSTGRID runs in tests: one that forgot its stand-in fails."""
    raise LiveError("is not reached from tests")


class Line:
    """The requests of one step, or of one plan, to one system."""

    def __init__(
        self,
        send: Send,
        name: str,
        hosts: Collection[str],
        seconds: float,
        *,
        allowed: Callable[[], None],
        read_only: bool,
        wait: Callable[[float], object] = time.sleep,
    ) -> None:
        self._send = send
        self._name = name
        self._hosts = frozenset(hosts)
        self._left = seconds  # for the requests and the waits between them, and nothing else
        self._allowed = allowed  # raises when a switch is off
        self._read_only = read_only
        self._wait = wait
        # The last look, just before a request that changes something: it raises when that must not
        # be done. steps.py sets it.
        self.before_change: Callable[[], None] = _nothing

    def give(self, seconds: float) -> None:
        """At least this much time, to find out what became of a change."""
        self._left = max(self._left, seconds)

    def pause(self, seconds: float) -> bool:
        """Wait, if there is time for that. False: there is not."""
        if seconds >= self._left:
            return False
        self._left -= seconds
        self._wait(seconds)
        return True

    def _check(self, url: str) -> None:
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or parts.hostname not in self._hosts
            or parts.netloc != parts.hostname  # a port, or a name before an @
        ):
            raise LiveError(f"This is not an address of {self._name}")

    def request(
        self,
        request: HttpRequest,
        *,
        changes: bool,
        busy: Callable[[HttpResponse], bool] = lambda answer: answer.status == 429,
    ) -> HttpResponse:
        """The answer, when it is a clear one: done, or refused by the system. A change is sent
        once: when it was not done, NotYetError says so."""
        self._check(request.url)
        if changes and self._read_only:
            raise LiveError("This only reads: nothing may be changed here")
        problem: LiveError
        for attempt in range(1, ATTEMPTS + 1):
            wait = float(2 ** (attempt - 1))
            self._allowed()
            if changes:
                self.before_change()
            try:
                answer = self._once(request)
            except UnknownError as error:
                if changes:  # it may have been done: asking again could do it twice
                    raise UnknownError(f"{self._name} {error}") from None
                problem = LiveError(f"{self._name} {error}")
            except LiveError as error:
                problem = LiveError(f"{self._name} {error}")
                if not isinstance(error, UnreachableError):
                    raise problem from None
            else:
                if busy(answer):  # it did nothing, so asking again is safe
                    wait = _asked_to_wait(answer.headers) or wait
                    problem = BusyError(f"{self._name} asked us to slow down. Try again later")
                elif answer.status >= 500 or answer.status >= 400 and answer.status not in CLEAR_NO:
                    text = f"{self._name} had an error of its own"
                    if answer.status < 500:
                        text = f"{self._name} gave no clear answer (status {answer.status})"
                    if changes:
                        raise UnknownError(text)
                    problem = LiveError(text)
                elif 300 <= answer.status < 400:
                    raise LiveError(f"{self._name} pointed to another address, which we refuse")
                else:
                    return answer
            if changes:
                raise NotYetError(str(problem), wait)
            if attempt == ATTEMPTS or not self.pause(wait):
                raise problem
        raise AssertionError("unreachable")  # pragma: no cover

    def _once(self, request: HttpRequest) -> HttpResponse:
        if self._left <= 0:
            raise LiveError(f"There was no time left to ask {self._name}")
        start = time.monotonic()
        try:
            return self._send(request, min(self._left, TIMEOUT_SECONDS))
        finally:
            self._left -= time.monotonic() - start


def _asked_to_wait(headers: dict[str, str]) -> float | None:
    after = headers.get("retry-after", "")
    if after.isascii() and after.isdigit():
        return min(float(after), 86_400.0)
    reset = headers.get("x-rate-limit-reset", "")  # Okta: the moment, in seconds since 1970
    if reset.isascii() and reset.isdigit() and len(reset) < 12:
        return max(1.0, int(reset) - time.time())
    return None
