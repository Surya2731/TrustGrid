"""FND-11: the web server's own access log must not carry query strings or personal data.

Found in a live run: uvicorn logged `GET /api/v1/identities?search=<an email address>` in clear.
"""

import io
import logging
from collections.abc import Iterator

import pytest

from helpers import make_app
from trustgrid.core.logging import AccessLogGuard

ACCESS = "uvicorn.access"


@pytest.fixture
def access_output() -> Iterator[io.StringIO]:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger(ACCESS)
    old_level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    yield stream
    logger.removeHandler(handler)
    logger.setLevel(old_level)
    for guard in [f for f in logger.filters if isinstance(f, AccessLogGuard)]:
        logger.removeFilter(guard)


def emit(path: str, client: str = "203.0.113.45:51234") -> None:
    logging.getLogger(ACCESS).info('%s - "%s %s HTTP/%s" %d', client, "GET", path, "1.1", 200)


def test_fnd_11_the_app_installs_the_guard_once(access_output: io.StringIO) -> None:
    make_app()
    make_app()
    guards = [f for f in logging.getLogger(ACCESS).filters if isinstance(f, AccessLogGuard)]
    assert len(guards) == 1


def test_fnd_11_query_strings_never_reach_the_access_log(access_output: io.StringIO) -> None:
    make_app()
    emit("/api/v1/identities?search=alice@corp.example&class=human")
    line = access_output.getvalue()
    assert "alice" not in line
    assert "class=human" not in line
    assert "/api/v1/identities" in line
    assert "200" in line
    assert "GET" in line


def test_fnd_11_client_addresses_are_masked_in_the_access_log(access_output: io.StringIO) -> None:
    make_app()
    emit("/api/v1/health")
    line = access_output.getvalue()
    assert "203.0.113.45" not in line
    assert "203.0.*.*:51234" in line


def test_fnd_11_personal_data_in_the_path_is_masked(access_output: io.StringIO) -> None:
    make_app()
    emit("/api/v1/identities/alice@corp.example")
    assert "alice@" not in access_output.getvalue()


def test_fnd_11_a_record_with_unexpected_arguments_still_passes_through(
    access_output: io.StringIO,
) -> None:
    make_app()
    logging.getLogger(ACCESS).info("started for %s on %d", "alice@corp.example", 8000)
    logging.getLogger(ACCESS).info("plain message")
    out = access_output.getvalue()
    assert "alice@" not in out
    assert "plain message" in out
