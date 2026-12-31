"""What a role that may not see registered people is told about their alerts (TEL-09, IDN-13).

Candidates and contractors are shown by GET /people-risk, which needs `people.read`. An alert or an
incident about them must not give the same away to a role without it. Such a reader still sees that
the alert is there, with its rule, severity, times and status, so that every number agrees, but not
who it is about, and a search never confirms that a reference or a fingerprint exists.

What counts is what an alert rests on, never which rule raised it: anybody can write a rule about
`person_registered` events. The reader is whoever the session is bound to, so no route can forget
to ask. The queries that need this are in db/incident_repository.py.
"""

import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import replace
from typing import Any

from sqlalchemy import event
from sqlalchemy.orm import ORMExecuteState, Session, with_loader_criteria

from trustgrid.audit.recorder import SYSTEM, actor_of
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.db.exposure_repository import PERSON_REGISTERED
from trustgrid.db.models import EventRecord
from trustgrid.detect.engine import Alert

PEOPLE = "_people"  # in an alert's evidence, never shown: an event of it registered somebody
HIDDEN = "_hidden"  # in what such a reader is given: this one says less than what is stored
LABEL = "Registered people"
DETAILS = "the details need access to contractor risk"
WORDS = "What was written here needs access to contractor risk"
SOMEBODY = "Somebody: who it is needs access to contractor risk"
_OURS = re.compile(r"Closed with INC-\d+")  # a reason nobody wrote


def hides_people(session: Session) -> bool:
    """Whether this session works for somebody who may not see registered people. Work that no
    person asked for sees everything."""
    actor = actor_of(session)
    return actor != SYSTEM and Permission.PEOPLE_READ not in permissions_of(actor.role)


def rests_on_people(actions: Iterable[str], evidence: Iterable[Mapping[str, Any]] = ()) -> bool:
    """Whether these events, or an alert with this evidence, registered somebody."""
    return PERSON_REGISTERED in actions or any(
        e.get(PEOPLE) or PERSON_REGISTERED in e.get("actions", ()) for e in evidence
    )


def sentence(entity: str, references: Collection[str], *, compared: bool) -> str:
    """Says that people share something only when that is what the alert found: several of them
    under one value that is not one of them. `compared`: the rule counted different people."""
    people = {r.casefold() for r in references}
    if not compared or len(people) < 2 or entity == "*" or entity.casefold() in people:
        return f"This is about registered people; {DETAILS}"
    many = "Two" if len(people) == 2 else "Several"
    return f"{many} registered people share something; {DETAILS}"


def hidden_values(alert: Any) -> dict[str, Any]:
    """What a stored alert about registered people says instead."""
    evidence = alert.evidence
    only = list(evidence.get("actions", ())) == [PERSON_REGISTERED]
    compared = only and evidence.get("distinct") is not None
    return {
        "entity": LABEL,
        "entity_key": "",
        "identity_id": None,
        "event_ids": [],
        "correlation_keys": [],
        "message": sentence(alert.entity, evidence.get("targets", ()), compared=compared),
        "evidence": {HIDDEN: True},
    }


def hidden_reason(reason: str | None) -> str | None:
    """Why an alert was judged as it was: people's own words, which may name somebody."""
    return reason if reason is None or _OURS.fullmatch(reason) else WORDS


def hidden_text(kind: str, text: str, author: str | None) -> str:
    """An entry in the activity of an incident about registered people: what was done, without
    what people wrote about it."""
    if kind == "note":  # also those of a playbook run, which may name what it acted on
        return WORDS
    if author is None or kind in ("created", "assigned"):  # our own words, which name rules
        return text
    return text.split(": ")[0]


def hidden_action(kind: str, target: str | None, reason: str | None) -> dict[str, Any]:
    """A step of a playbook run on such an incident: that it was there and how it ended, without
    what it was aimed at. A step of kind `none` has a channel for a target, which says nothing,
    but its message may hold names."""
    return {
        "target": target if target is None or kind == "none" else LABEL,
        "reason": None if reason is None else WORDS,
        "before": None,
        "after": None,
        "rollback_reason": None,
    }


def hidden_check(note: str | None, evidence: str | None, *, account: bool) -> dict[str, Any]:
    """What a second-channel check says instead. What people wrote is left out of every check, and
    so is its subject, unless it is an `account` the reader can look up among the identities. The
    register of people is never asked: a check that is hidden because it names one of them would
    say that somebody is in there."""
    return {
        "note": None if note is None else WORDS,
        "evidence": None if evidence is None else WORDS,
        **({} if account else {"subject": SOMEBODY}),
    }


def without_people(alerts: Iterable[Alert], registered: Mapping[str, str | None]) -> list[Alert]:
    """Alerts that were worked out and not stored. `registered`: the reference in each event that
    registered somebody."""
    return [_hide(a, registered) for a in alerts]


def _hide(alert: Alert, registered: Mapping[str, str | None]) -> Alert:
    ids: Sequence[str] = alert.all_event_ids or alert.event_ids
    mine = [i for i in ids if i in registered]
    if not mine:
        return alert
    references = {r for i in mine if (r := registered[i])}
    compared = len(mine) == len(ids) and alert.evidence.get("distinct") is not None
    return replace(
        alert,
        entity=LABEL,
        event_ids=(),
        all_event_ids=(),
        message=sentence(alert.entity, references, compared=compared),
        evidence={},
    )


def _no_registrations(state: ORMExecuteState) -> None:
    if state.is_select:
        state.statement = state.statement.options(
            with_loader_criteria(
                EventRecord, EventRecord.action != PERSON_REGISTERED, include_aliases=True
            )
        )


def leave_out_registrations(session: Session) -> None:
    """For such a reader, make the session read events as if nobody had been registered: the event
    names the person, and even a count would confirm that somebody is known. Like the organization
    filter in db/tenancy.py, this reaches every query of the session that follows."""
    if hides_people(session) and not event.contains(session, "do_orm_execute", _no_registrations):
        event.listen(session, "do_orm_execute", _no_registrations)
