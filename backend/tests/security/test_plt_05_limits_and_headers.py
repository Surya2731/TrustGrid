"""PLT-05-T02 and T03: how many requests one address may make, and the headers of every answer."""

import re
from collections import Counter
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request

from helpers import GOOD_PASSWORD, add_user, make_app, make_settings
from incident_helpers import API
from trustgrid.api import ratelimit
from trustgrid.api.ratelimit import SIGN_IN, address_of
from trustgrid.api.security import route_contexts

HEALTH = f"{API}/health"
LIST = f"{API}/identities"
LOGIN = f"{API}/auth/login"
WEB = "http://localhost:5173"


class Clock:
    """Time that stands still, so that no test depends on how fast this computer is."""

    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def time(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    found = Clock()
    monkeypatch.setattr("time.time", found.time)
    return found


def of(app: FastAPI, address: str = "192.0.2.1") -> TestClient:
    return TestClient(app, raise_server_exceptions=False, client=(address, 50_000))


def codes(client: TestClient, n: int, url: str = LIST, **more: Any) -> Counter[int]:
    return Counter(client.get(url, **more).status_code for _ in range(n))


# T02 ----------------------------------------------------------------------------------------------
def test_plt_05_t02_a_hundred_requests_a_second_are_refused(clock: Clock) -> None:
    app = make_app(rate_limit_per_second=50)
    client = of(app)
    assert codes(client, 100) == {401: 50, 429: 50}
    refused = client.get(LIST, headers={"Origin": WEB, "X-Request-ID": "abc"})
    assert refused.status_code == 429
    assert refused.json() == {
        "code": "too_many_requests",
        "message": "Too many requests. Try again in a moment.",
        "details": None,
        "request_id": "abc",
    }
    assert refused.headers["retry-after"] == "1"
    assert refused.headers["x-request-id"] == "abc"
    assert refused.headers["access-control-allow-origin"] == WEB  # the web app can read it
    clock.now += 2
    assert client.get(LIST).status_code == 401


def test_plt_05_t02_it_really_happens_with_the_real_clock() -> None:
    client = of(make_app(rate_limit_per_second=5))
    assert codes(client, 100)[429] > 0


def test_plt_05_t02_each_address_has_its_own_limit(clock: Clock) -> None:
    app = make_app(rate_limit_per_second=5)
    assert codes(of(app), 10)[429] == 5
    assert codes(of(app, "192.0.2.2"), 5) == {401: 5}


def test_plt_05_t02_a_header_does_not_give_a_new_address(clock: Clock) -> None:
    client = of(make_app(rate_limit_per_second=5))
    found = Counter(
        client.get(
            LIST,
            headers={
                "X-Forwarded-For": f"198.51.100.{n}",
                "X-Real-IP": f"198.51.100.{n}",
                "Forwarded": f"for=198.51.100.{n}",
            },
        ).status_code
        for n in range(20)
    )
    assert found == {401: 5, 429: 15}


@pytest.mark.parametrize(
    ("one", "other", "same"),
    [
        ("192.0.2.1", "192.0.2.1", True),
        ("192.0.2.1", "192.0.2.2", False),
        ("192.0.2.1", "::ffff:192.0.2.1", True),
        ("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", True),  # one subscriber
        ("2001:db8:1:2::1", "2001:db8:1:3::1", False),
        ("fe80::1%eth0", "fe80::2%eth0", True),
        ("testclient", "testclient", True),
    ],
)
def test_plt_05_t02_who_counts_as_one(one: str, other: str, same: bool) -> None:
    def who(host: str) -> str:
        return address_of(Request({"type": "http", "client": (host, 1), "headers": []}))

    assert (who(one) == who(other)) is same


def test_plt_05_t02_without_an_address_there_is_one_limit_for_all() -> None:
    assert address_of(Request({"type": "http", "client": None, "headers": []})) == "unknown"


def test_plt_05_t02_health_and_preflights_are_not_limited(clock: Clock) -> None:
    client = of(make_app(rate_limit_per_second=5))
    assert codes(client, 10)[429] == 5
    assert codes(client, 30, HEALTH) == {200: 30}
    ask = {"Origin": WEB, "Access-Control-Request-Method": "GET"}
    assert client.options(LIST, headers=ask).status_code == 200


def test_plt_05_t02_signing_in_is_limited_more_strictly(clock: Clock) -> None:
    """Over many accounts, so that no single one is locked: ten a minute instead of a second."""
    app = make_app(rate_limit_per_second=10)
    add_user(app, email="ann@example.com")
    client = of(app)
    found: Counter[int] = Counter()
    for n in range(30):
        clock.now += 1
        body = {"email": f"user{n}@example.com", "password": "wrong"}
        found[client.post(LOGIN, json=body).status_code] += 1
    assert found == {401: 10, 429: 20}
    right = {"email": "ann@example.com", "password": GOOD_PASSWORD}
    refused = client.post(LOGIN, json=right)
    assert refused.status_code == 429
    assert 1 <= int(refused.headers["retry-after"]) <= 60
    assert client.get(LIST).status_code == 401  # the rest of the API still answers
    assert of(app, "192.0.2.9").post(LOGIN, json=right).status_code == 200
    clock.now += 121
    assert client.post(LOGIN, json=right).status_code == 200


def test_plt_05_t02_every_route_that_checks_a_password_or_a_code_is_on_the_list() -> None:
    paths = {c.path or "" for c in route_contexts(make_app())}
    assert paths >= SIGN_IN
    checking = re.compile(
        r"/auth/(login|password|mfa/(verify|confirm)"
        r"|passkeys/login/(options|verify)|sso/(login|callback))$"
    )
    assert {p for p in paths if checking.search(p)} == SIGN_IN


def test_plt_05_t02_a_slash_at_the_end_is_no_way_round(clock: Clock) -> None:
    client = of(make_app(rate_limit_per_second=3))
    for _ in range(3):
        client.post(f"{LOGIN}/", json={}, follow_redirects=False)
        clock.now += 1.5
    assert client.post(LOGIN, json={}).status_code == 429


def test_plt_05_t02_the_default_and_off(clock: Clock) -> None:
    assert make_settings().requests_per_second == 0  # in tests, unless they set it
    assert make_settings(env="dev").requests_per_second == 50
    assert codes(of(make_app()), 200) == {401: 200}
    assert codes(of(make_app(rate_limit_per_second=0)), 200) == {401: 200}


def test_plt_05_t02_variables_of_the_library_do_not_switch_it_off(
    clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RATELIMIT_ENABLED", "false")
    monkeypatch.setenv("RATELIMIT_STORAGE_URL", "redis://203.0.113.1")
    monkeypatch.setenv("RATELIMIT_STRATEGY", "nonsense")
    assert codes(of(make_app(rate_limit_per_second=5)), 10)[429] == 5


def test_plt_05_t02_what_is_counted_is_forgotten(clock: Clock) -> None:
    limits = ratelimit._Limits(5)
    for n in range(300):
        limits.wait(Request({"type": "http", "path": LIST, "headers": [], "client": (f"h{n}", 1)}))
    storage = limits._limiter.storage
    clock.now += 600
    for _ in range(3):  # it cleans up while it is used
        clock.now += 1
        limits.wait(Request({"type": "http", "path": LIST, "headers": [], "client": ("h", 1)}))
        storage.timer.join()  # type: ignore[union-attr]
    assert len(storage.storage) < 10  # type: ignore[union-attr]


# T03 ----------------------------------------------------------------------------------------------
def assert_secure(headers: Any) -> None:
    policy = headers["content-security-policy"]
    assert policy.startswith("default-src 'none'")
    assert "frame-ancestors 'none'" in policy
    assert int(re.fullmatch(r"max-age=(\d+)", headers["strict-transport-security"])[1]) >= 31536000
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert len(headers.get_list("content-security-policy")) == 1


def test_plt_05_t03_every_answer_has_the_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    app = make_app(rate_limit_per_second=1000)
    add_user(app)
    client = of(app)
    body = {"email": "analyst@example.com", "password": GOOD_PASSWORD}
    signed_in = client.post(LOGIN, json=body)
    bearer = {"Authorization": f"Bearer {signed_in.json()['access_token']}"}

    def broken(*_: Any, **__: Any) -> None:
        raise RuntimeError("boom")

    answers = {
        200: client.get(LIST, headers=bearer),
        401: client.get(LIST),
        403: client.get(f"{API}/settings", headers=bearer),
        404: client.get("/nowhere"),
        405: client.delete(HEALTH),
        422: client.post(LOGIN, json={}),
    }
    monkeypatch.setattr("trustgrid.api.routes.platform.problem_board", broken)
    answers[500] = client.get(f"{API}/coverage/problems", headers=bearer)
    preflight = {"Origin": WEB, "Access-Control-Request-Method": "GET"}
    for status, answer in answers.items():
        assert answer.status_code == status, answer.text
        assert_secure(answer.headers)
    assert_secure(client.options(LIST, headers=preflight).headers)
    assert_secure(client.get("/openapi.json").headers)
    limited = of(make_app(rate_limit_per_second=1))
    refused = [limited.get(LIST) for _ in range(50)]
    assert_secure(next(a for a in refused if a.status_code == 429).headers)


@pytest.mark.parametrize("page", ["/docs", "/redoc", "/docs/oauth2-redirect"])
def test_plt_05_t03_the_documentation_may_load_what_it_needs_and_no_more(page: str) -> None:
    answer = of(make_app(env="dev")).get(page)
    assert answer.status_code == 200
    assert_secure(answer.headers)
    rules = dict(
        rule.strip().split(" ", 1) for rule in answer.headers["content-security-policy"].split(";")
    )
    assert "'unsafe-inline'" in rules["script-src"]
    for kind, pattern in (
        ("script-src", r'<script src="(https://[^/"]+)'),
        ("style-src", r'<link [^>]*href="(https://[^/"]+)[^>]*rel="stylesheet"'),
        ("style-src", r'<link [^>]*rel="stylesheet"[^>]*href="(https://[^/"]+)'),
        ("img-src", r'rel="shortcut icon" href="(https://[^/"]+)'),
    ):
        for host in re.findall(pattern, answer.text):
            assert host in rules[kind].split(), (kind, host)
    assert "'self'" in rules["connect-src"]  # it reads /openapi.json


def test_plt_05_t03_production_has_no_documentation_and_no_exception_for_it() -> None:
    key = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
    answer = of(make_app(env="prod", mfa_encryption_key=key)).get("/docs")
    assert answer.status_code == 404
    assert "unsafe-inline" not in answer.headers["content-security-policy"]
