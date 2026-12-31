"""TEL-09: what is said instead of who, and who is told less."""

from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy.orm import Session

from trustgrid.audit.recorder import SYSTEM, AuditActor, bind_actor
from trustgrid.detect.engine import Alert
from trustgrid.incidents.privacy import (
    PEOPLE,
    hidden_action,
    hidden_reason,
    hidden_text,
    hides_people,
    rests_on_people,
    sentence,
    without_people,
)
from trustgrid.schemas.user import Role

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)


@pytest.mark.parametrize(
    ("role", "hides"),
    [
        (Role.ADMIN, False), (Role.ANALYST, False), (Role.AUDITOR, False),
        (Role.ENTERPRISE, False), (Role.VIEWER, True), (Role.CUSTOMER, True),
        ("anonymous", True), ("no-such-role", True), ("system", True),
    ],
)  # fmt: skip
def test_who_is_told_less(role: str, hides: bool) -> None:
    with Session() as session:
        assert hides_people(session) is False  # detection and the demo read everything
        bind_actor(session, AuditActor("u", "u@example.com", str(getattr(role, "value", role))))
        assert hides_people(session) is hides
        bind_actor(session, SYSTEM)
        assert hides_people(session) is False


@pytest.mark.parametrize(
    ("entity", "references", "only", "start"),
    [
        ("f1", ["A", "B"], True, "Two registered people share"),
        ("f1", ["A", "B", "C"], True, "Several registered people share"),
        ("f1", ["A", "a"], True, "This is about"),  # one person, spelled twice
        ("A", ["A", "B"], True, "This is about"),
        ("*", ["A", "B"], True, "This is about"),
        ("f1", ["A", "B"], False, "This is about"),
        ("f1", [], True, "This is about"),
    ],
)
def test_the_sentence_claims_only_what_was_found(
    entity: str, references: list[str], only: bool, start: str
) -> None:
    said = sentence(entity, references, compared=only)
    assert said.startswith(start)
    assert said.endswith("the details need access to contractor risk")


@pytest.mark.parametrize(
    ("actions", "evidence", "about"),
    [
        (["login"], [], False),
        (["login", "person_registered"], [], True),
        ([], [{"actions": ["person_registered"]}], True),
        ([], [{"actions": ["login"], PEOPLE: True}], True),  # it was the eleventh action
        ([], [{}], False),
    ],
)
def test_what_an_alert_rests_on_decides(
    actions: list[str], evidence: list[dict[str, Any]], about: bool
) -> None:
    assert rests_on_people(actions, evidence) is about


def test_a_reason_of_ours_stays_and_one_that_only_looks_like_it_does_not() -> None:
    assert hidden_reason(None) is None
    assert hidden_reason("Closed with INC-0007") == "Closed with INC-0007"
    assert "CAND-1" not in str(hidden_reason("Closed with INC-0007, it was CAND-1"))
    assert "CAND-1" not in str(hidden_reason("Closed with INC-0007\nCAND-1"))


@pytest.mark.parametrize(
    ("kind", "text", "author", "shown"),
    [
        ("created", "Opened by hand from 1 alert: DR-027 X", "a@b.c", None),
        ("alert", "An alert joined: DR-027 X", None, None),
        ("assigned", "Given to a@b.c", "a@b.c", None),
        ("alert", "Alert DR-027 X dismissed: it is Ann", "a@b.c", "Alert DR-027 X dismissed"),
        ("status", "Closed: Ann: again", "a@b.c", "Closed"),
        ("edited", "Renamed to: Ann", "a@b.c", "Renamed to"),
        ("evidence", "1 event kept as evidence: Ann", "a@b.c", "1 event kept as evidence"),
    ],
)
def test_what_people_wrote_is_cut_from_the_activity(
    kind: str, text: str, author: str | None, shown: str | None
) -> None:
    assert hidden_text(kind, text, author) == (shown or text)


@pytest.mark.parametrize("author", [None, "a@b.c"])
def test_a_note_is_hidden_whoever_wrote_it(author: str | None) -> None:
    assert "Ann" not in hidden_text("note", "RUN-0001 did nothing for Ann", author)


def test_a_step_of_a_playbook_run_does_not_say_what_it_was_aimed_at() -> None:
    aimed = hidden_action("account", "CAND-1", "No account CAND-1")
    assert "CAND-1" not in str(aimed)
    assert aimed["target"] == "Registered people"
    message = hidden_action("none", "on-call", None)
    assert (message["target"], message["reason"], message["after"]) == ("on-call", None, None)
    assert hidden_action("host", None, None)["target"] is None


def test_an_event_past_those_an_alert_names_counts_too() -> None:
    def alert(*ids: str) -> Alert:
        return Alert(
            "R", "r", "low", "", "f1", NOW, NOW, NOW, len(ids), ids[:1], "f1", {"x": "A"},
            all_event_ids=ids,
        )  # fmt: skip

    kept, hidden = without_people([alert("e1", "e2"), alert("e3", "p1")], {"p1": "A"})
    assert kept == alert("e1", "e2")
    assert (hidden.entity, hidden.event_ids, hidden.evidence) == ("Registered people", (), {})
    assert hidden.count == 2
