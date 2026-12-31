"""One https request, with nothing clever: certificates are checked, redirects are not followed
(a redirect could carry the credential to another host) and the answer has a size limit."""

import http.client
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from trustgrid.collect.errors import CollectError

TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 50 * 1024 * 1024


@dataclass(frozen=True)
class HttpRequest:
    url: str
    headers: dict[str, str] = field(default_factory=dict, repr=False)  # holds the credential
    method: str = "GET"
    body: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]  # names in lower case; repeated ones joined with ", "
    body: bytes


Fetch = Callable[[HttpRequest], HttpResponse]


def fetch(request: HttpRequest) -> HttpResponse:
    parts = urlsplit(request.url)
    if parts.scheme != "https" or not parts.hostname:
        raise CollectError("bad_address", "Only https addresses are read")
    connection = http.client.HTTPSConnection(
        parts.hostname,
        parts.port or 443,
        timeout=TIMEOUT_SECONDS,
        context=ssl.create_default_context(),
    )
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        connection.request(request.method, target, body=request.body, headers=request.headers)
        answer = connection.getresponse()
        body = answer.read(MAX_RESPONSE_BYTES + 1)
        headers: dict[str, str] = {}
        for name, value in answer.getheaders():
            key = name.lower()
            headers[key] = f"{headers[key]}, {value}" if key in headers else value
    except ssl.SSLCertVerificationError:
        raise CollectError(
            "bad_certificate", "The vendor's certificate could not be verified"
        ) from None
    except (TimeoutError, OSError, http.client.HTTPException):
        raise CollectError("unreachable", "The vendor could not be reached") from None
    finally:
        connection.close()
    if len(body) > MAX_RESPONSE_BYTES:
        raise CollectError("too_large", "The vendor's answer is larger than the limit")
    return HttpResponse(answer.status, headers, body)
