"""One https call to the identity provider (FND-16), stricter than the collectors' client
(collect/http.py) because a person is waiting and the address may come from a document: the whole
answer must arrive within a few seconds and be small, and a host other than the configured issuer
must have a public address, so a document cannot point us at a machine inside our own network.
Certificates are checked, redirects are not followed, and no proxy is used."""

import http.client
import socket
import ssl
import threading
from collections.abc import Callable
from contextlib import suppress
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address
from urllib.parse import urlsplit

from trustgrid.auth.sso_errors import SsoUnavailableError
from trustgrid.collect.http import HttpRequest, HttpResponse

CONNECT_SECONDS = 5
TOTAL_SECONDS = 10  # from the connection, before the TLS handshake, to the last byte
MAX_RESPONSE_BYTES = 256 * 1024

_NAT64 = IPv6Network("64:ff9b::/96")

# (request, whether only public addresses are allowed)
SsoFetch = Callable[[HttpRequest, bool], HttpResponse]


def is_public(address: str) -> bool:
    """Judged by where it leads: some IPv6 addresses are only an envelope for an IPv4 one."""
    found = ip_address(address.split("%", 1)[0])
    if isinstance(found, IPv6Address):
        if found in _NAT64:
            found = IPv4Address(found.packed[-4:])
        else:
            found = found.ipv4_mapped or found.sixtofour or found
    return found.is_global and not found.is_multicast


def _connect(host: str, port: int, public_only: bool) -> ssl.SSLSocket:
    """Connected, but nothing was said yet: the caller does the TLS handshake."""
    plain = socket.create_connection((host, port), timeout=CONNECT_SECONDS)
    try:
        # The address really connected to, so a name that changes its answer gains nothing.
        if public_only and not is_public(plain.getpeername()[0]):
            raise SsoUnavailableError("internal_address")
        return ssl.create_default_context().wrap_socket(
            plain, server_hostname=host, do_handshake_on_connect=False
        )
    except BaseException:
        plain.close()
        raise


def fetch(request: HttpRequest, public_only: bool) -> HttpResponse:
    parts = urlsplit(request.url)
    if parts.scheme != "https" or not parts.hostname:
        raise SsoUnavailableError("bad_address")
    port = parts.port or 443
    connection = http.client.HTTPSConnection(parts.hostname, port)
    late = threading.Event()
    timer: threading.Timer | None = None
    try:
        secured = _connect(parts.hostname, port, public_only)
        connection.sock = secured

        def cut_off() -> None:
            """A timeout per read is not enough: a byte now and then would hold us forever."""
            late.set()
            with suppress(OSError):
                socket.socket.shutdown(secured, socket.SHUT_RDWR)

        timer = threading.Timer(TOTAL_SECONDS, cut_off)
        timer.daemon = True
        timer.start()
        secured.do_handshake()
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        connection.request(request.method, target, body=request.body, headers=request.headers)
        answer = connection.getresponse()
        body = answer.read(MAX_RESPONSE_BYTES + 1)
    except ssl.SSLCertVerificationError:
        raise SsoUnavailableError("bad_certificate") from None
    except (OSError, http.client.HTTPException, ValueError):
        raise SsoUnavailableError("too_slow" if late.is_set() else "unreachable") from None
    finally:
        if timer is not None:
            timer.cancel()
        connection.close()
    if late.is_set():
        raise SsoUnavailableError("too_slow")
    if len(body) > MAX_RESPONSE_BYTES:
        raise SsoUnavailableError("too_large")
    return HttpResponse(
        answer.status, {name.lower(): value for name, value in answer.getheaders()}, body
    )
