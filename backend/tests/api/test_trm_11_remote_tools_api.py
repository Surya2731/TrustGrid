"""TRM-11 through the API: remote-access tools on hosts, approved or not."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from exposure_helpers import Headers, ok, refused_for, two_organizations
from incident_helpers import API, alerts, detect, event, sign_in, store
from trustgrid.schemas.event import Event, SourceType, Surface, Target
from trustgrid.schemas.user import Role

URL = f"{API}/remote-tools"
APPROVE = f"{API}/reference-lists/approved_remote_tools/entries"
NOW = datetime.now(UTC)
HOUR = timedelta(hours=1)


def endpoint(action: str, host: str | None = "WS-01", who: str = "ann", ago: timedelta = HOUR,
             **more: Any) -> Event:  # fmt: skip
    more = {"source_id": "edr", "source_type": SourceType.ENDPOINT, "surface": Surface.ENDPOINT,
            "device_id": host, **more}  # fmt: skip
    return event(NOW - ago, who, action, **more)


def ran(image: str, **more: Any) -> Event:
    return endpoint("process_create", attributes={"image": image}, **more)


def installed(product: str, **more: Any) -> Event:
    return endpoint("software_installed", target=Target(type="software", id=product), **more)


def tools(client: TestClient, headers: Headers, **query: Any) -> dict[str, Any]:
    return ok(client.get(URL, headers=headers, params=query))


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ADMIN)


def test_trm_11_t01_a_tool_that_is_not_on_the_list_is_flagged(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    store(app, [ran(r"C:\Users\ann\Downloads\ANYDESK.exe"), ran(r"C:\Windows\explorer.exe")])
    found = tools(client, admin)
    (item,) = found["items"]
    assert (item["key"], item["host"], item["status"]) == ("anydesk", "WS-01", "unapproved")
    assert "not on the list" in item["reason"]
    assert "file name only" in item["reason"]
    assert (item["accounts"], item["installed_at"], item["events"]) == (["ann"], None, 1)
    assert (found["approved"], found["unapproved"], found["hosts_seen"]) == (0, 1, 1)
    assert found["truncated"] is False


def test_trm_11_t02_an_approved_tool_and_host_is_fine(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    store(app, [ran("teamviewer.exe", host="HELP-01"), ran("teamviewer.exe", host="ws-02")])
    ok(client.post(APPROVE, json={"value": "teamviewer", "scope": "help-01"}, headers=admin), 201)
    found = {i["host"]: i for i in tools(client, admin)["items"]}
    assert found["HELP-01"]["status"] == "approved"
    assert found["HELP-01"]["reason"].startswith("Approved for this device")
    assert found["ws-02"]["status"] == "unapproved"
    assert "other devices" in found["ws-02"]["reason"]


def test_trm_11_t03_an_install_in_the_endpoint_log_is_shown_and_raises_an_alert(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    store(app, [installed("AnyDesk 8.0.10"), ran(r"C:\x\anydesk.exe", ago=HOUR / 2)])
    (item,) = tools(client, admin)["items"]
    assert item["installed_at"] is not None
    assert (item["events"], "file name" in item["reason"]) == (2, False)
    detect(app, now=NOW)
    assert [a["rule_id"] for a in alerts(client, admin)] == ["DR-018"]


def test_trm_11_the_key_that_is_shown_is_what_approves_the_tool(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    store(app, [installed("N-able Take Control Agent"), installed("Tactical RMM", host="WS-02")])
    before = tools(client, admin)["items"]
    assert {i["status"] for i in before} == {"unapproved"}
    assert any(i["key"] != i["tool"].lower() for i in before)  # the name alone would not do
    for item in before:
        ok(client.post(APPROVE, json={"value": item["key"]}, headers=admin), 201)
    after = tools(client, admin)
    assert {i["status"] for i in after["items"]} == {"approved"}
    assert (after["approved"], after["unapproved"]) == (2, 0)


def test_trm_11_an_approval_for_a_time_covers_only_that_time(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    store(app, [ran("anydesk.exe", ago=timedelta(days=3))])
    today = {"value": "anydesk", "starts_at": (NOW - HOUR).isoformat()}
    ok(client.post(APPROVE, json=today, headers=admin), 201)
    (item,) = tools(client, admin)["items"]
    assert item["status"] == "unapproved"
    assert "outside the time" in item["reason"]
    assert tools(client, admin, days=1)["items"] == []


def test_trm_11_one_entry_for_each_tool_and_host_whatever_its_case(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    more = [ran("AnyDesk.exe", host="ws-01", who=f"user{n:02}") for n in range(25)]
    store(app, [ran("anydesk.exe", host="WS-01"), *more, ran("anydesk.exe", host=None)])
    (item,) = tools(client, admin)["items"]
    assert (item["events"], len(item["accounts"])) == (26, 20)


def test_trm_11_only_endpoint_logs_count_and_no_log_is_not_a_clean_bill(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    other = ran("anydesk.exe", source_type=SourceType.PROXY)
    store(app, [other, endpoint("process_create", attributes={"image": 5}, source_id="x",
                                source_type=SourceType.PROXY)])  # fmt: skip
    found = tools(client, admin)
    assert (found["items"], found["hosts_seen"]) == ([], 0)
    store(app, [endpoint("process_create", attributes={"image": 5}),
                endpoint("process_create", attributes={}),
                endpoint("software_installed")])  # fmt: skip
    found = tools(client, admin)
    assert (found["items"], found["hosts_seen"]) == ([], 1)
    for days in (0, 91, "x"):
        assert client.get(URL, headers=admin, params={"days": days}).status_code == 422


def test_trm_11_when_there_is_too_much_it_says_so(app: FastAPI, client: TestClient) -> None:
    app.state.settings = app.state.settings.model_copy(update={"detect_max_events": 3})
    admin = sign_in(client, app, Role.ADMIN)
    store(app, [ran("anydesk.exe", ago=HOUR * n) for n in range(1, 6)])
    found = tools(client, admin)
    assert (found["truncated"], found["items"][0]["events"]) == (True, 3)


def test_trm_11_organizations_and_their_approvals_are_apart(
    client: TestClient, app: FastAPI
) -> None:
    admin, a, b = two_organizations(client, app)
    for headers in (a, b):
        store(app, [ran("anydesk.exe")], headers["X-Organization"])
    ok(client.post(APPROVE, json={"value": "anydesk"}, headers=a), 201)
    assert [i["status"] for i in tools(client, a)["items"]] == ["approved"]
    assert [i["status"] for i in tools(client, b)["items"]] == ["unapproved"]
    everyone = tools(client, admin)["items"]  # staff looking at both at once
    assert {i["organization_id"]: i["status"] for i in everyone} == {
        a["X-Organization"]: "approved", b["X-Organization"]: "unapproved",
    }  # fmt: skip


def test_trm_11_who_may_read_it(client: TestClient, app: FastAPI) -> None:
    _, a, _ = two_organizations(client, app)
    assert refused_for(client, app, a["X-Organization"], "GET", URL) == {"customer", "nobody"}
