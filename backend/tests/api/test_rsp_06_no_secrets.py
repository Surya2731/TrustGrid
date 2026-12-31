"""RSP-06: notes on incidents and alerts refuse passwords, codes and keys, as those on checks do."""

from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from incident_helpers import (
    API,
    NOW,
    alerts,
    detect,
    incidents,
    kept,
    machine_login,
    sign_in,
    store,
)
from trustgrid.core.errors import InvalidRequestError
from trustgrid.verification.service import _without_secrets

T = NOW - timedelta(hours=8)
Headers = dict[str, str]
SECRETS = [
    "The password is Winter2026!",
    "He read back the code 482 913",
    "token=ab12cd34ef56",
    "-----BEGIN RSA PRIVATE KEY-----",
]
FINE = [
    "Sessions revoked and password reset. Before closing: what was opened?",
    "Ticket 482913, called on +49 30 1234567",
    "The hash is 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
]


@pytest.fixture
def staff(client: TestClient, app: FastAPI) -> Headers:
    return sign_in(client, app)


@pytest.fixture
def incident(client: TestClient, app: FastAPI, staff: Headers) -> str:
    store(app, machine_login(T))
    detect(app)
    return str(incidents(client, staff)[0]["id"])


def everywhere(
    client: TestClient, staff: Headers, incident: str
) -> dict[str, tuple[str, str, Any]]:
    """Each place that takes a note: how it is named, and the request but for the text."""
    alert = alerts(client, staff)[0]
    own = f"/incidents/{incident}"
    return {
        "note": ("The note", f"POST {own}/notes", lambda t: {"text": t}),
        "evidence": (
            "The note",
            f"POST {own}/evidence",
            lambda t: {"event_ids": alert["event_ids"], "note": t},
        ),
        "alert": (
            "The reason",
            f"PATCH /alerts/{alert['id']}",
            lambda t: {"status": "acknowledged", "reason": t},
        ),
        "alerts": (
            "The reason",
            "POST /alerts/bulk",
            lambda t: {"ids": [alert["id"]], "status": "dismissed", "reason": t},
        ),
        "closing": (
            "The resolution",
            f"PATCH {own}",
            lambda t: {"status": "closed", "resolution": t},
        ),
    }


@pytest.mark.parametrize("place", ["note", "evidence", "alert", "alerts", "closing"])
def test_rsp_06_a_secret_is_refused_in_the_words_of_a_check_and_nothing_is_saved(
    client: TestClient, staff: Headers, incident: str, place: str
) -> None:
    what, request, body = everywhere(client, staff, incident)[place]
    method, path = request.split(" ")
    before = kept(client, staff, incident)
    for text in SECRETS:
        answer = client.request(method, f"{API}{path}", json=body(text), headers=staff)
        assert answer.status_code == 422, text
        with pytest.raises(InvalidRequestError) as same:
            _without_secrets(text, what)
        assert answer.json()["message"] == same.value.message
        assert text not in answer.text
    assert kept(client, staff, incident) == before


@pytest.mark.parametrize("text", FINE)
def test_rsp_06_ordinary_notes_pass(
    client: TestClient, staff: Headers, incident: str, text: str
) -> None:
    for place, (_, request, body) in everywhere(client, staff, incident).items():
        method, path = request.split(" ")
        answer = client.request(method, f"{API}{path}", json=body(text), headers=staff)
        assert answer.status_code in (200, 201), (place, answer.text)


def test_rsp_06_a_secret_far_down_a_long_note_is_found(
    client: TestClient, staff: Headers, incident: str
) -> None:
    """The check of a text reads 2000 characters, a note has up to 5000."""
    url = f"{API}/incidents/{incident}/notes"
    for before in (0, 1950, 1985, 1999, 2000, 3500, 4900):
        filler = ("they called the desk again " * 200)[:before]
        text = f"{filler} The password is Winter2026! ".ljust(5000, ".")[:5000]
        answer = client.post(url, json={"text": text}, headers=staff)
        assert answer.status_code == 422, before
    long = ("Ticket 482913 of the desk, order 12345678. " * 200)[:5000]
    assert client.post(url, json={"text": long}, headers=staff).status_code == 201
