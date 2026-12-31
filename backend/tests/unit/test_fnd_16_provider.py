"""FND-16: talking to the provider: discovery, keys, the code, and answers meant to hurt."""

import base64
import threading
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlsplit

import pytest

from helpers import make_settings
from sso_helpers import (
    CLIENT_ID,
    CLIENT_SECRET,
    ISSUER,
    SSO_SETTINGS,
    FakeProvider,
    answer,
    jwk,
    rsa_key,
)
from trustgrid.auth import sso_provider
from trustgrid.auth.sso_errors import SsoFailedError, SsoOffError, SsoUnavailableError
from trustgrid.auth.sso_provider import SsoProvider
from trustgrid.core.errors import ExternalCallsDisabledError


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def fake() -> FakeProvider:
    return FakeProvider()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def provider(fake: FakeProvider, clock: Clock) -> SsoProvider:
    return SsoProvider(make_settings(**SSO_SETTINGS), fake, clock)


def go(provider: SsoProvider) -> str:
    return provider.authorization_url(state="st", nonce="the-nonce", challenge=CHALLENGE)


VERIFIER = "a-verifier"
CHALLENGE = "NORfwpEYKakZsuYgaey8PFmACPx5Ikq_PyZGYQ7p8NI"  # its S256


def exchange(provider: SsoProvider, fake: FakeProvider) -> dict[str, Any]:
    code, _ = fake.approve(go(provider))
    return provider.claims_for(code, verifier=VERIFIER, nonce="the-nonce")


def problem(provider: SsoProvider) -> str:
    with pytest.raises(SsoUnavailableError) as caught:
        go(provider)
    return caught.value.reason


def test_fnd_16_the_browser_is_sent_with_everything_the_flow_needs(
    provider: SsoProvider, fake: FakeProvider
) -> None:
    parts = urlsplit(go(provider))
    asked = {k: v[0] for k, v in parse_qs(parts.query).items()}
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == f"{ISSUER}/authorize"
    assert asked == {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": "http://localhost:5173/sso/callback",
        "scope": "openid email profile",
        "state": "st",
        "nonce": "the-nonce",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }


def test_fnd_16_a_document_cannot_replace_our_part_of_the_address(
    provider: SsoProvider, fake: FakeProvider
) -> None:
    fake.document["authorization_endpoint"] += "?p=policy&redirect_uri=https://evil.example"
    asked = parse_qs(urlsplit(go(provider)).query)
    assert asked["p"] == ["policy"]
    assert asked["redirect_uri"] == ["http://localhost:5173/sso/callback"]


def test_fnd_16_groups_are_asked_for_only_where_that_is_known(
    provider: SsoProvider, fake: FakeProvider
) -> None:
    fake.document["scopes_supported"] = ["openid", "groups"]
    assert parse_qs(urlsplit(go(provider)).query)["scope"] == ["openid email profile groups"]


def test_fnd_16_the_code_is_swapped_with_the_secret_in_a_header(
    provider: SsoProvider, fake: FakeProvider
) -> None:
    assert exchange(provider, fake)["sub"] == "person-1"
    sent = fake.requests[-2]
    pair = f"{quote_plus(CLIENT_ID)}:{quote_plus(CLIENT_SECRET)}".encode()
    assert sent.headers["Authorization"] == "Basic " + base64.b64encode(pair).decode()
    assert b"client_secret" not in (sent.body or b"")
    assert CLIENT_SECRET not in repr(sent)
    assert VERIFIER not in repr(sent)


def test_fnd_16_or_in_the_body_where_the_provider_takes_only_that(
    provider: SsoProvider, fake: FakeProvider
) -> None:
    fake.document["token_endpoint_auth_methods_supported"] = ["client_secret_post"]
    assert exchange(provider, fake)["sub"] == "person-1"
    sent = fake.requests[-2]
    assert parse_qs((sent.body or b"").decode())["client_secret"] == [CLIENT_SECRET]
    assert "Authorization" not in sent.headers


def test_fnd_16_what_was_read_is_kept_for_an_hour(
    provider: SsoProvider, fake: FakeProvider, clock: Clock
) -> None:
    exchange(provider, fake)
    exchange(provider, fake)
    assert (fake.asked("openid-configuration"), fake.asked("keys")) == (1, 1)
    clock.now += 3601
    exchange(provider, fake)
    assert (fake.asked("openid-configuration"), fake.asked("keys")) == (2, 2)


# Keys that change ------------------------------------------------------------------------------
def test_fnd_16_new_keys_are_picked_up_at_once(provider: SsoProvider, fake: FakeProvider) -> None:
    exchange(provider, fake)
    fake.key, fake.kid = rsa_key("second"), "k2"
    assert exchange(provider, fake)["sub"] == "person-1"
    assert fake.asked("keys") == 2


def test_fnd_16_an_unknown_key_id_is_refused_and_does_not_flood_the_provider(
    provider: SsoProvider, fake: FakeProvider, clock: Clock
) -> None:
    fake.published = [jwk(rsa_key(), "k1")]
    fake.kid = "made-up"
    for _ in range(5):
        with pytest.raises(SsoFailedError) as caught:
            exchange(provider, fake)
        assert caught.value.reason == "token_key"
    assert fake.asked("keys") == 2  # the first time, and once more in case it was new
    clock.now += 11
    with pytest.raises(SsoFailedError):
        exchange(provider, fake)
    assert fake.asked("keys") == 3


def test_fnd_16_a_withdrawn_key_stops_working(
    provider: SsoProvider, fake: FakeProvider, clock: Clock
) -> None:
    exchange(provider, fake)
    fake.published = [jwk(rsa_key("second"), "k2")]
    clock.now += 3601
    with pytest.raises(SsoFailedError):
        exchange(provider, fake)


def test_fnd_16_a_key_set_with_nothing_usable(provider: SsoProvider, fake: FakeProvider) -> None:
    fake.published = [{"kty": "oct", "k": "AA", "kid": "k1"}]
    with pytest.raises(SsoUnavailableError) as caught:
        exchange(provider, fake)
    assert caught.value.reason == "no_keys"


# Hostile documents and answers -----------------------------------------------------------------
def test_fnd_16_a_document_of_another_issuer_is_refused(
    provider: SsoProvider, fake: FakeProvider
) -> None:
    fake.document["issuer"] = "https://evil.example"
    assert problem(provider) == "other_issuer"


@pytest.mark.parametrize("name", ["authorization_endpoint", "token_endpoint", "jwks_uri"])
@pytest.mark.parametrize(
    "address",
    [
        None,
        5,
        "",
        "http://login.idp.example/x",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "//login.idp.example/x",
        "https://",
        "https://user:pw@login.idp.example/x",
        "https://login.idp.example@evil.example/x",
        "https://evil.example\\@login.idp.example/x",
        "https://login.idp.example/x#part",
        "https://login.idp.example/x y",
        "https://login.idp.example/\r\nX: y",
        "https://169.254.169.254/latest",
        "https://[::1]/x",
        "https://localhost/x",
        "https://intranet/x",
        "https://other.example:8443/x",
        "https://login.idp.example:99999/x",
        "https://[broken/x",
        "https://login.idp.example/" + "a" * 3000,
    ],
)
def test_fnd_16_an_address_we_will_not_use(
    provider: SsoProvider, fake: FakeProvider, name: str, address: object
) -> None:
    fake.document[name] = address
    assert problem(provider) == "bad_endpoint"
    assert len(fake.requests) == 1  # only the document itself was read


def test_fnd_16_another_host_is_fine_but_must_be_public(
    provider: SsoProvider, fake: FakeProvider
) -> None:
    fake.document["jwks_uri"] = "https://keys.idp-files.example/v1/keys"
    exchange(provider, fake)
    assert fake.public_only == {"openid-configuration": False, "token": False, "keys": True}


def test_fnd_16_an_issuer_without_https_is_never_called(fake: FakeProvider) -> None:
    with pytest.raises(ValueError, match="sso_issuer must start with https"):
        make_settings(**(SSO_SETTINGS | {"sso_issuer": "http://login.idp.example"}))
    # and the provider does not count on the settings having been checked
    settings = make_settings(**SSO_SETTINGS).model_copy(
        update={"sso_issuer": "http://login.idp.example"}
    )
    assert problem(SsoProvider(settings, fake)) == "bad_endpoint"
    assert fake.requests == []


@pytest.mark.parametrize(
    ("body", "status", "reason"),
    [
        (b"<html>", 200, "not_json"),
        (b"[]", 200, "not_json"),
        (b"\xff\xfe", 200, "not_json"),
        (b"[" * 100_000, 200, "not_json"),
        (b"{}", 200, "other_issuer"),
        (b"{}", 302, "unexpected_status"),
        (b"{}", 500, "unexpected_status"),
    ],
)
def test_fnd_16_an_answer_that_is_no_document(
    provider: SsoProvider, fake: FakeProvider, body: bytes, status: int, reason: str
) -> None:
    fake.instead["openid-configuration"] = lambda: answer(body, status)
    assert problem(provider) == reason


@pytest.mark.parametrize("status", [400, 401, 403])
def test_fnd_16_a_refused_code(provider: SsoProvider, fake: FakeProvider, status: int) -> None:
    for body in ({"error": "invalid_grant"}, {"error": ["x"]}, b"<html>"):
        fake.instead["token"] = lambda body=body: answer(body, status)
        with pytest.raises(SsoFailedError) as caught:
            exchange(provider, fake)
        assert caught.value.reason == "code_refused"


def test_fnd_16_a_token_answer_of_another_shape(provider: SsoProvider, fake: FakeProvider) -> None:
    for body in ({}, {"id_token": 5}, {"id_token": None}):
        fake.instead["token"] = lambda body=body: answer(body)
        with pytest.raises(SsoFailedError):
            exchange(provider, fake)
    for status in (302, 429, 500):
        fake.instead["token"] = lambda status=status: answer({}, status)
        with pytest.raises(SsoUnavailableError):
            exchange(provider, fake)


def test_fnd_16_a_provider_that_is_down_is_not_asked_by_everyone(
    provider: SsoProvider, fake: FakeProvider, clock: Clock
) -> None:
    fake.instead["openid-configuration"] = lambda: answer({}, 500)
    for _ in range(4):
        assert problem(provider) == "unexpected_status"
    assert len(fake.requests) == 1
    del fake.instead["openid-configuration"]
    clock.now += 6
    assert go(provider)


def test_fnd_16_a_slow_provider_holds_only_a_few_of_our_workers(
    provider: SsoProvider, fake: FakeProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sso_provider, "MAX_AT_ONCE", 1)
    provider = SsoProvider(make_settings(**SSO_SETTINGS), fake)
    inside, leave = threading.Event(), threading.Event()

    def slow() -> Any:
        inside.set()
        leave.wait(10)
        return answer(fake.document)

    fake.instead["openid-configuration"] = slow
    first = threading.Thread(target=lambda: go(provider))
    first.start()
    assert inside.wait(10)
    assert problem(provider) == "busy"
    leave.set()
    first.join(10)
    assert go(provider)  # the place was given back


# Off -------------------------------------------------------------------------------------------
def test_fnd_16_nothing_leaves_while_outside_calls_are_off(fake: FakeProvider) -> None:
    settings = make_settings(**(SSO_SETTINGS | {"allow_external_calls": False}))
    provider = SsoProvider(settings, fake)  # even if somebody builds one by hand
    with pytest.raises(ExternalCallsDisabledError):
        go(provider)
    assert fake.requests == []


def test_fnd_16_an_incomplete_configuration_makes_no_provider(fake: FakeProvider) -> None:
    for missing in ("sso_issuer", "sso_client_id", "sso_client_secret"):
        with pytest.raises(SsoOffError):
            SsoProvider(make_settings(**(SSO_SETTINGS | {missing: None})), fake)
