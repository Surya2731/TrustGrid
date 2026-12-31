"""TEL-08, TEL-10: what the incidents of the attack stories say, through stored detection."""

from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from incident_helpers import API, alerts, incidents, kept, sign_in


def played(client: TestClient, staff: dict[str, str], name: str) -> tuple[Any, Any]:
    answer = client.post(f"{API}/scenarios/{name}/play", headers=staff)
    assert answer.status_code == 200, answer.text
    return incidents(client, staff), alerts(client, staff, page_size=200)


@pytest.mark.parametrize(
    ("name", "label", "fast"),
    [("SC-04", "ransomware", None), ("SC-09", None, True), ("SC-11", "data_extortion", None)],
)
def test_tel_10_t03_a_story_is_one_critical_incident_with_its_label(
    client: TestClient, app: FastAPI, name: str, label: str | None, fast: bool | None
) -> None:
    staff = sign_in(client, app)
    found, raised = played(client, staff, name)
    [worst] = [i for i in found if i["severity"] == "critical"]
    detail = kept(client, staff, worst["id"])
    assert {"ransomware", "data_extortion"} & set(worst["labels"]) == ({label} if label else set())
    # In SC-11 the sign-in raises nothing: the theft is the first thing that is seen.
    # Nobody can say how long that took.
    assert (worst["time_to_exfil_minutes"] is None) == (name == "SC-11")
    assert detail["exfiltrated_at"] is not None
    if fast:
        assert "fast_exfiltration" in worst["labels"]
        assert [a["incident_id"] for a in raised if a["rule_id"] == "DR-029"] == [worst["id"]]


def test_dr_029_and_labels_stay_silent_in_an_ordinary_week(
    client: TestClient, app: FastAPI
) -> None:
    found, raised = played(client, sign_in(client, app), "SC-12")
    assert [a["rule_id"] for a in raised if a["severity"] in ("high", "critical")] == []
    assert [i for i in found if i["labels"] or i["severity"] in ("high", "critical")] == []
