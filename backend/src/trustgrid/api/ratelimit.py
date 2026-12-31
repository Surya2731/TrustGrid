"""How many requests one address may make (PLT-05).

Two limits, both for the address the connection comes from: `rate_limit_per_second` for everything,
and the same number *a minute* for the routes that check a password or a code, so that guessing
passwords over many accounts is slow (one account is locked after a few wrong ones anyway). Health
checks are not counted.

The address is the one the server saw. X-Forwarded-For is never read here, because anybody can send
it and would get a fresh limit with each request. Behind a reverse proxy every user therefore has
the address of the proxy, and they share one limit. Then either

* tell the server which proxy to believe: `uvicorn --proxy-headers --forwarded-allow-ips=<its
  address>`. The server then puts the user's address in place of the proxy's before we see it. The
  proxy must append to X-Forwarded-For or set it itself, and never pass on only what it was sent; or
* limit in the proxy, and set TRUSTGRID_RATE_LIMIT_PER_SECOND=0.

Without a proxy, start it with `--no-proxy-headers`: uvicorn believes the header of anybody on the
same computer unless it is told not to.

The counts are in memory, for the one server process that TRUSTGRID runs as (see api/locks.py).
"""

import math
import time
from ipaddress import IPv6Address, ip_address, ip_network

from limits import RateLimitItem, RateLimitItemPerMinute, RateLimitItemPerSecond
from slowapi import Limiter
from starlette.requests import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from trustgrid.api.errors import error_response

_API = "/api/v1"
NOT_LIMITED = frozenset({f"{_API}/health"})
SIGN_IN = frozenset(
    {
        f"{_API}/auth/login",
        f"{_API}/auth/mfa/verify",
        f"{_API}/auth/mfa/confirm",
        f"{_API}/auth/passkeys/login/options",
        f"{_API}/auth/passkeys/login/verify",
        f"{_API}/auth/password",
        f"{_API}/auth/sso/login",
        f"{_API}/auth/sso/callback",
    }
)


def address_of(request: Request) -> str:
    """Whom to count a request for. One IPv6 subscriber has a whole /64 network, and can take
    another address in it for each request, so that network counts as one."""
    if request.client is None:
        return "unknown"
    try:
        address = ip_address(request.client.host)
    except ValueError:
        return request.client.host[:255]
    if isinstance(address, IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ip_network((address.packed, 64), strict=False))
    return str(address)


class RateLimitMiddleware:
    """Add it before CORS, so that the web app can read the answer, and preflights are free."""

    def __init__(self, app: ASGIApp, *, per_second: int) -> None:
        self.app = app
        self._limits = _Limits(per_second) if per_second else None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and self._limits is not None:
            wait = self._limits.wait(Request(scope))
            if wait is not None:
                response = error_response(
                    429,
                    "too_many_requests",
                    "Too many requests. Try again in a moment.",
                    headers={"Retry-After": str(wait)},
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


class _Limits:
    def __init__(self, per_second: int) -> None:
        # Said here, or slowapi would take them from RATELIMIT_* variables.
        self._limiter = Limiter(
            key_func=address_of, strategy="sliding-window-counter", storage_uri="memory://"
        ).limiter
        self._all = RateLimitItemPerSecond(per_second)
        self._sign_in = RateLimitItemPerMinute(per_second)

    def wait(self, request: Request) -> int | None:
        """How many seconds to wait. None: go on."""
        path = str(request.scope["path"]).rstrip("/")
        if path in NOT_LIMITED:
            return None
        address = address_of(request)
        if not self._limiter.hit(self._all, "all", address):
            return self._seconds(self._all, "all", address)
        if path in SIGN_IN and not self._limiter.hit(self._sign_in, "sign-in", address):
            return self._seconds(self._sign_in, "sign-in", address)
        return None

    def _seconds(self, limit: RateLimitItem, name: str, address: str) -> int:
        reset = self._limiter.get_window_stats(limit, name, address).reset_time
        return min(max(1, math.ceil(reset - time.time())), limit.get_expiry())
