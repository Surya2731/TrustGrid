"""What the imports tell the rules: a lookalike package (DR-024), two people on one device (DR-027).
And what must stay quiet: ordinary updates and people who share nothing."""

from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from exposure_helpers import Headers, ok, upload
from incident_helpers import API, alerts, detect, sign_in


@pytest.fixture
def analyst(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


def fired(client: TestClient, app: FastAPI, headers: Headers) -> set[str]:
    detect(app, now=datetime.now(UTC))
    return {a["rule_id"] for a in alerts(client, headers)}


def send(client: TestClient, headers: Headers, body: str) -> None:
    ok(
        client.post(
            f"{API}/supply/projects",
            params={"name": "Shop", "filename": "requirements.txt"},
            content=body,
            headers={**headers, "Content-Type": "text/plain"},
        ),
        201,
    )


def person(reference: str, **more: Any) -> dict[str, Any]:
    return {"reference": reference, "name": reference, **more}


def test_trm_09_a_new_lookalike_raises_an_alert_and_ordinary_updates_do_not(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    send(client, analyst, "requests==2.31.0\nreqeusts==1.0\n")  # a first list tells nothing
    send(client, analyst, "requests==2.32.0\nreqeusts==1.0\nflask==3.0.0\n")
    assert fired(client, app, analyst) == set()
    send(client, analyst, "requests==2.32.0\nflask==3.0.0\ncrytography==43.0.0\n")
    assert fired(client, app, analyst) == {"DR-024"}


def test_idn_13_two_people_on_one_device_raise_an_alert_and_others_do_not(
    client: TestClient, app: FastAPI, analyst: Headers
) -> None:
    first = [person("C-1", device_id="aa-11"), person("C-2", device_id="bb-22"), person("C-3")]
    ok(upload(client, analyst, "people", first), 202)
    ok(upload(client, analyst, "people", first), 202)
    ok(upload(client, analyst, "people", [person("C-2", device_id="cc-33")]), 202)
    assert fired(client, app, analyst) == set()
    ok(upload(client, analyst, "people", [person("C-4", device_id="AA-11")]), 202)
    assert fired(client, app, analyst) == {"DR-027"}
