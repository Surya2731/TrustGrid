"""TEL-15: reading a vendor's API: pages, retries, read-only credentials, and no surprises."""

import base64
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from trustgrid.collect.errors import CollectError
from trustgrid.collect.http import HttpRequest, HttpResponse, fetch
from trustgrid.collect.pack import packs
from trustgrid.collect.readers import ApiReader, Batch

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)
CREDENTIAL = "s3cr3t-value"
GUID = "11111111-2222-3333-4444-555555555555"
SETTINGS = {
    "okta": {"domain": "acme.okta.com"},
    "github-audit": {"organization": "acme"},
    "entra-signin": {"tenant_id": GUID, "client_id": GUID},
}
Answer = HttpResponse | CollectError


def answer(body: Any = None, status: int = 200, **headers: str) -> HttpResponse:
    named = {k.replace("_", "-"): v for k, v in headers.items()}
    return HttpResponse(status, named, json.dumps([] if body is None else body).encode())


class Vendor:
    """Gives the answers in order and remembers what was asked."""

    def __init__(self, *answers: Answer) -> None:
        self.answers = list(answers)
        self.asked: list[HttpRequest] = []
        self.slept: list[float] = []

    def __call__(self, request: HttpRequest) -> HttpResponse:
        self.asked.append(request)
        found = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(found, CollectError):
            raise found
        return found

    def reader(self, pack_id: str, checkpoint: datetime | None = NOW) -> ApiReader:
        api = packs()[pack_id].api
        assert api is not None
        return ApiReader(
            api, SETTINGS[pack_id], CREDENTIAL, checkpoint, NOW, self, self.slept.append
        )

    def pull(self, pack_id: str = "okta", checkpoint: datetime | None = NOW) -> list[Batch]:
        return list(self.reader(pack_id, checkpoint).batches())


def query(request: HttpRequest) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(request.url).query).items()}


def refusal(call: Callable[[], object]) -> CollectError:
    with pytest.raises(CollectError) as caught:
        call()
    return caught.value


def link(url: str) -> str:
    return f'<https://acme.okta.com/api/v1/logs>; rel="self", <{url}>; rel="next"'


def test_tel_15_t02_all_pages_are_read_and_a_429_is_waited_out() -> None:
    second, third = (f"https://acme.okta.com/api/v1/logs?after={n}" for n in (2, 3))
    vendor = Vendor(
        answer([{"n": 1}], link=link(second)),
        answer(status=429, retry_after="7"),
        answer([{"n": 2}], link=link(third)),
        answer([{"n": 3}]),
    )
    batches = vendor.pull()
    assert [json.loads(b.data) for b in batches] == [[{"n": 1}], [{"n": 2}], [{"n": 3}]]
    assert [r.url for r in vendor.asked[1:]] == [second, second, third]
    assert vendor.slept == [7]
    # the place is only moved once the whole window is in
    assert [b.checkpoint for b in batches] == [None, None, NOW]


def test_tel_15_the_first_pull_goes_back_a_week_one_day_at_a_time() -> None:
    vendor = Vendor(answer([]))
    batches = vendor.pull(checkpoint=None)
    assert len(batches) == 7
    assert query(vendor.asked[0]) == {
        "since": "2026-12-18T12:00:00Z",
        "until": "2026-12-19T12:00:00Z",
        "sortOrder": "ASCENDING",
        "limit": "1000",
    }
    assert [b.checkpoint for b in batches][-1] == NOW


def test_tel_15_later_pulls_overlap_a_little_for_events_that_arrive_late() -> None:
    vendor = Vendor(answer([]))
    vendor.pull(checkpoint=NOW - timedelta(minutes=15))
    assert query(vendor.asked[0])["since"] == "2026-12-25T11:35:00Z"
    assert len(vendor.asked) == 1


def test_tel_15_github_is_asked_with_a_search_phrase_and_a_bearer_token() -> None:
    vendor = Vendor(answer([], x_oauth_scopes="read:audit_log"))
    vendor.pull("github-audit")
    asked = vendor.asked[0]
    assert asked.url.startswith("https://api.github.com/orgs/acme/audit-log?")
    assert query(asked)["phrase"] == "created:2026-12-25T11:45:00Z..2026-12-25T12:00:00Z"
    assert asked.headers["Authorization"] == f"Bearer {CREDENTIAL}"


def access_token(*roles: str) -> str:
    claims = base64.urlsafe_b64encode(json.dumps({"roles": roles}).encode()).decode().rstrip("=")
    return f"head.{claims}.signature"


def test_tel_15_entra_signs_in_first_and_then_follows_the_next_link() -> None:
    token = access_token("AuditLog.Read.All")
    following = "https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=x"
    vendor = Vendor(
        answer({"access_token": token}),
        answer({"value": [{"n": 1}], "@odata.nextLink": following}),
        answer({"value": []}),
    )
    assert len(vendor.pull("entra-signin")) == 2
    signin, first, second = vendor.asked
    assert signin.method == "POST"
    assert signin.url == f"https://login.microsoftonline.com/{GUID}/oauth2/v2.0/token"
    form = parse_qs((signin.body or b"").decode())
    assert form["scope"] == ["https://graph.microsoft.com/.default"]
    assert first.headers["Authorization"] == f"Bearer {token}"
    assert query(first)["$filter"] == (
        "createdDateTime ge 2026-12-25T11:00:00Z and createdDateTime le 2026-12-25T12:00:00Z"
    )
    assert second.url == following


@pytest.mark.parametrize(
    ("pack_id", "answers"),
    [
        ("github-audit", [answer([], x_oauth_scopes="read:audit_log, repo")]),
        ("entra-signin", [answer({"access_token": access_token("Directory.ReadWrite.All")})]),
    ],
)
def test_tel_15_t01_a_credential_that_can_change_things_is_refused(
    pack_id: str, answers: list[Answer]
) -> None:
    vendor = Vendor(*answers)
    error = refusal(lambda: vendor.pull(pack_id))
    assert error.code == "write_access"
    assert len(vendor.asked) == 1  # and nothing was read with it


@pytest.mark.parametrize("token", ["opaque", "a.b.c", "a.bnVsbA.c", "a.eyJyb2xlcyI6MX0.c"])
def test_tel_15_a_token_that_does_not_say_what_it_can_do_is_used(token: str) -> None:
    vendor = Vendor(answer({"access_token": token}), answer({"value": []}))
    assert len(vendor.pull("entra-signin")) == 1


@pytest.mark.parametrize(
    ("status", "code"),
    [
        (400, "credential_refused"),
        (401, "credential_refused"),
        (403, "not_allowed"),
        (404, "not_found"),
        (302, "bad_answer"),
    ],
)
def test_tel_15_a_refusal_is_final_and_says_what_to_fix(status: int, code: str) -> None:
    vendor = Vendor(answer(status=status))
    assert refusal(vendor.pull).code == code
    assert len(vendor.asked) == 1


def test_tel_15_a_broken_vendor_is_tried_four_times_with_longer_waits() -> None:
    vendor = Vendor(answer(status=503))
    assert refusal(vendor.pull).code == "vendor_error"
    assert (len(vendor.asked), vendor.slept) == (4, [1, 2, 4])


def test_tel_15_a_lost_connection_is_tried_again() -> None:
    vendor = Vendor(CollectError("unreachable", "x"), answer([]))
    assert len(vendor.pull()) == 1
    assert refusal(Vendor(CollectError("unreachable", "x")).pull).code == "unreachable"
    assert refusal(Vendor(CollectError("bad_certificate", "x")).pull).code == "bad_certificate"


@pytest.mark.parametrize(
    "limited",
    [
        answer(status=429, retry_after="600"),
        answer(status=429, x_rate_limit_reset=str(int(NOW.timestamp()) + 600)),
        answer(status=403, x_ratelimit_remaining="0", retry_after="600"),
    ],
)
def test_tel_15_a_long_wait_is_left_to_the_schedule(limited: HttpResponse) -> None:
    vendor = Vendor(limited)
    error = refusal(vendor.pull)
    assert (error.code, error.retry_after, vendor.slept) == ("rate_limited", 600, [])


@pytest.mark.parametrize(
    "following", ["https://evil.test/collect", "http://acme.okta.com/api/v1/logs?after=2"]
)
def test_tel_15_a_next_link_to_another_host_never_gets_the_credential(following: str) -> None:
    vendor = Vendor(answer([], link=link(following)))
    assert refusal(vendor.pull).code == "bad_address"
    assert len(vendor.asked) == 1


def test_tel_15_pages_that_go_round_in_a_circle_are_stopped() -> None:
    vendor = Vendor(answer([], link=link("https://acme.okta.com/api/v1/logs?after=2")))
    assert refusal(vendor.pull).code == "endless_pages"


@pytest.mark.parametrize("pack_id", ["okta", "entra-signin"])
@pytest.mark.parametrize("body", [b"<html>sign in</html>", b'{"error": 1}', b'"text"'])
def test_tel_15_an_answer_that_is_not_a_list_of_events_is_an_error(
    pack_id: str, body: bytes
) -> None:
    answers: list[Answer] = [HttpResponse(200, {}, body)]
    if pack_id == "entra-signin":
        answers.insert(0, answer({"access_token": "opaque"}))
    vendor = Vendor(*answers)
    assert refusal(lambda: vendor.pull(pack_id)).code == "bad_answer"


def test_tel_15_microsoft_without_a_token_is_an_error() -> None:
    assert refusal(lambda: Vendor(answer({"x": 1})).pull("entra-signin")).code == "bad_answer"


def test_tel_15_a_long_backlog_is_split_over_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("trustgrid.collect.readers.MAX_PAGES_PER_RUN", 3)
    reader = Vendor(answer([])).reader("okta", None)
    batches = list(reader.batches())
    assert (len(batches), reader.more) == (3, True)
    assert batches[-1].checkpoint == NOW - timedelta(days=4)


def test_tel_15_t03_the_credential_is_in_no_error_and_no_repr() -> None:
    vendor = Vendor(answer(status=401))
    error = refusal(vendor.pull)
    assert CREDENTIAL not in f"{error!r} {error} {vendor.asked[0]!r}"


def test_tel_15_the_real_client_refuses_anything_but_https() -> None:
    for url in ("http://acme.okta.com/", "file:///etc/passwd", "https:///x"):
        assert refusal(lambda url=url: fetch(HttpRequest(url))).code == "bad_address"  # type: ignore[misc]
