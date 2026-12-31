"""RSP-07: the ranking over the API."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from exposure_helpers import Headers, ok, refused_for, two_organizations, upload
from incident_helpers import API, sign_in
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID as DEFAULT
from trustgrid.schemas.user import Role

EXPOSURE = f"{API}/exposure"
FILE = """name,kind,owner,internet_facing,log_source_id,known_exploited,controls
esx-01,hypervisor,ops,no,,,
vpn-01,vpn,ops,yes,,CVE-2026-0001,
vpn-02,vpn,ops,yes,,CVE-2026-0001,virtual_patch
edge-01,edge,,yes,,,
"""


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


def test_rsp_07_the_ranking_with_its_reasons(client: TestClient, staff: Headers) -> None:
    ok(upload(client, staff, "infrastructure", FILE), 202)
    found = ok(client.get(EXPOSURE, headers=staff))
    assert [i["asset"]["name"] for i in found["items"]] == ["vpn-01", "vpn-02", "edge-01", "esx-01"]
    assert [i["rank"] for i in found["items"]] == [1, 2, 3, 4]
    assert found["total"] == 4
    for item in found["items"]:
        assert item["score"] == sum(r["points"] for r in item["reasons"])
    patched = found["items"][1]["reasons"]
    assert {"text": "A virtual patch blocks known attacks", "points": -20} in patched
    listed = ok(client.get(f"{API}/infrastructure", headers=staff))["items"]
    by_id = {a["id"]: a for a in listed}
    assert all(by_id[i["asset"]["id"]] == i["asset"] for i in found["items"])


def test_rsp_07_a_limit_shows_the_top_and_counts_all(client: TestClient, staff: Headers) -> None:
    ok(upload(client, staff, "infrastructure", FILE), 202)
    found = ok(client.get(EXPOSURE, headers=staff, params={"limit": 1}))
    assert (len(found["items"]), found["total"]) == (1, 4)
    for limit in (0, 201):
        params = {"limit": limit}
        assert client.get(EXPOSURE, headers=staff, params=params).status_code == 422


def test_rsp_07_nothing_imported(client: TestClient, staff: Headers) -> None:
    assert ok(client.get(EXPOSURE, headers=staff)) == {"items": [], "total": 0}


def test_rsp_07_another_organization_is_not_ranked(client: TestClient, app: FastAPI) -> None:
    admin, a, b = two_organizations(client, app)
    ok(upload(client, a, "infrastructure", FILE), 202)
    boss_b = sign_in(client, app, Role.ENTERPRISE, b["X-Organization"], email="boss@b.test")
    for headers in (b, boss_b, {**boss_b, "X-Organization": a["X-Organization"]}):
        assert ok(client.get(EXPOSURE, headers=headers))["total"] == 0
    assert ok(client.get(EXPOSURE, headers=admin))["total"] == 4


def test_rsp_07_who_may_see_it(client: TestClient, app: FastAPI) -> None:
    assert refused_for(client, app, DEFAULT, "GET", EXPOSURE) == {"customer", "nobody"}
