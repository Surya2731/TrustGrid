"""TRM-12 through the API: the list of hypervisors, VPNs and edge devices."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from exposure_helpers import Headers, ok, refused_for, two_organizations, upload
from incident_helpers import API, event, sign_in, store
from trustgrid.db.exposure_repository import InfrastructureRepository
from trustgrid.db.repositories import PurgeRepository
from trustgrid.db.session import session_scope
from trustgrid.exposure.import_service import save_assets
from trustgrid.schemas.event import SourceType, Surface
from trustgrid.schemas.user import Role

URL = f"{API}/infrastructure"
HEAD = "name,kind,vendor,product,version,owner,internet_facing,log_source_id,known_exploited\n"
HYPERVISORS = (
    HEAD + "esx-01,hypervisor,VMware,ESXi,8.0,infra@x.test,false,vcenter,\n"
    "esx-02,hypervisor,VMware,ESXi,7.0,,false,,\n"
    "vpn-01,vpn,Example,Gate,1.2,net@x.test,yes,vpn,cve-2024-0001; CVE-2024-0002\n"
)
NOW = datetime.now(UTC)


@pytest.fixture
def admin(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app, Role.ADMIN)


def listed(client: TestClient, headers: Headers, **query: Any) -> dict[str, Any]:
    return ok(client.get(URL, headers=headers, params=query))


def codes(page: dict[str, Any]) -> dict[str, list[str]]:
    return {i["name"]: [f["code"] for f in i["findings"]] for i in page["items"]}


def log(source: str, ago: timedelta, device: str | None = None) -> Any:
    return event(
        NOW - ago, "root", "login", source_id=source, source_type=SourceType.HYPERVISOR,
        surface=Surface.HYPERVISOR, device_id=device,
    )  # fmt: skip


def test_trm_12_t03_a_csv_of_hypervisors_is_registered(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    report = ok(upload(client, admin, "infrastructure", HYPERVISORS), 202)
    assert (report["status"], report["created"], report["failed"]) == ("completed", 3, 0)
    store(app, [log("vcenter", timedelta(hours=1))])
    page = listed(client, admin)
    assert codes(page) == {
        "esx-01": [],
        "esx-02": ["no_logs", "no_owner"],  # TRM-12-T01 and TRM-12-T02
        "vpn-01": ["known_exploited", "logs_stopped", "internet_facing"],
    }
    assert page["by_kind"] == {"hypervisor": 2, "vpn": 1}
    assert (page["without_owner"], page["without_logs"]) == (1, 1)
    vpn = page["items"][2]
    assert vpn["known_exploited"] == ["CVE-2024-0001", "CVE-2024-0002"]
    only = listed(client, admin, kind="vpn")
    assert [i["name"] for i in only["items"]] == ["vpn-01"]
    assert only["by_kind"] == page["by_kind"]
    assert client.get(URL, headers=admin, params={"kind": "toaster"}).status_code == 422


def test_trm_12_a_silent_device_is_found_behind_a_source_that_still_sends(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    rows = [{"name": n, "kind": "hypervisor", "internet_facing": False, "owner": "x",
             "log_source_id": "vcenter"} for n in ("ESX-01", "esx-02")]  # fmt: skip
    ok(upload(client, admin, "infrastructure", rows), 202)
    store(app, [log("vcenter", timedelta(days=9), "esx-01"),
                log("vcenter", timedelta(hours=1), "ESX-02")])  # fmt: skip
    page = listed(client, admin)
    assert codes(page) == {"ESX-01": ["logs_stopped"], "esx-02": []}
    assert "9 days" in page["items"][0]["findings"][0]["text"]


def test_trm_12_importing_again_updates_and_keeps_what_is_not_said(
    client: TestClient, admin: Headers
) -> None:
    ok(upload(client, admin, "infrastructure", HYPERVISORS), 202)
    same = ok(upload(client, admin, "infrastructure", HYPERVISORS), 202)
    assert (same["created"], same["updated"], same["unchanged"]) == (0, 0, 3)
    short = 'Name,Kind,Internet_Facing,Owner,Controls\nvpn-01,VPN,true,,"waf, MFA"\n'
    report = ok(upload(client, admin, "infrastructure", short), 202)
    assert (report["created"], report["updated"]) == (0, 1)
    vpn = next(i for i in listed(client, admin)["items"] if i["name"] == "vpn-01")
    assert (vpn["owner"], vpn["vendor"], vpn["controls"]) == (None, "Example", ["waf", "mfa"])


@pytest.mark.parametrize(
    ("change", "field"),
    [
        ({"name": ""}, "name"),
        ({"name": "x" * 256}, "name"),
        ({"name": "a\u202eb"}, "name"),
        ({"kind": "toaster"}, "kind"),
        ({"kind": None}, "kind"),
        ({"internet_facing": None}, "internet_facing"),
        ({"internet_facing": "maybe"}, "internet_facing"),
        ({"known_exploited": ["<script>"]}, "known_exploited"),
        ({"known_exploited": ["CVE-1-1"] * 51}, "known_exploited"),
        ({"known_exploited": {"a": 1}}, "known_exploited"),
        ({"controls": "prayer"}, "controls"),
    ],
)
def test_trm_12_a_bad_row_is_reported_and_not_repeated(
    client: TestClient, admin: Headers, change: dict[str, Any], field: str
) -> None:
    row = {"name": "a", "kind": "vpn", "internet_facing": True, **change}
    good = {"name": "good", "kind": "vpn", "internet_facing": False}
    report = ok(upload(client, admin, "infrastructure", [row, good]), 202)
    assert (report["created"], report["failed"]) == (1, 1)
    assert report["errors"][0]["field"] == field
    assert "script" not in report["errors"][0]["message"]
    strict = ok(upload(client, admin, "infrastructure", [row], strict=True), 202)
    assert (strict["status"], strict["created"]) == ("rejected", 0)


def test_trm_12_a_file_with_another_layout_is_refused(client: TestClient, admin: Headers) -> None:
    for query in ({"source_format": "okta"}, {"source": "aws"}):
        answer = upload(client, admin, "infrastructure", HYPERVISORS, **query)
        assert answer.status_code == 422
    assert upload(client, admin, "infrastructure", "name,kind\na,vpn\n").status_code in (400, 422)


def test_trm_12_organizations_are_apart_and_deleting_takes_only_one(
    client: TestClient, app: FastAPI
) -> None:
    admin, a, b = two_organizations(client, app)
    for headers in (a, b):  # the same names in both are different devices
        assert ok(upload(client, headers, "infrastructure", HYPERVISORS), 202)["created"] == 3
    store(app, [log("vcenter", timedelta(hours=1))], b["X-Organization"])
    assert codes(listed(client, a))["esx-01"] == ["logs_stopped"]  # B's logs are not A's
    assert client.delete(URL, headers=admin).status_code == 422  # which one?
    assert ok(client.delete(URL, headers=a)) == {"deleted": 3}
    assert (len(listed(client, a)["items"]), len(listed(client, b)["items"])) == (0, 3)


def test_trm_12_who_may_read_and_delete(client: TestClient, app: FastAPI) -> None:
    _, a, _ = two_organizations(client, app)
    org = a["X-Organization"]
    assert refused_for(client, app, org, "GET", URL) == {"customer", "nobody"}
    assert refused_for(client, app, org, "DELETE", URL) == {
        "analyst", "viewer", "auditor", "enterprise", "customer", "nobody",
    }  # fmt: skip


def test_trm_12_the_purge_of_generated_data_leaves_real_assets(
    client: TestClient, app: FastAPI, admin: Headers
) -> None:
    ok(upload(client, admin, "infrastructure", HYPERVISORS), 202)
    with session_scope(app.state.session_factory) as session:
        row = {"name": "demo", "kind": "edge", "internet_facing": True}
        save_assets(session, [row], NOW, synthetic=True)
        assert len(InfrastructureRepository(session).all()) == 4
        PurgeRepository(session).delete_dataset("synthetic", None)
        left = [r.name for r in InfrastructureRepository(session).all()]
    assert left == ["esx-01", "esx-02", "vpn-01"]
