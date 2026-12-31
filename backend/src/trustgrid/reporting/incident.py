"""The report of one incident, from what is stored about it (RSP-09). Pure code.

It says what happened, what that means, what was done and what is left to do. What is not known is
said as well: a report that is silent about a gap reads as if there were none.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from trustgrid.api.schemas_incidents import IncidentActivity, IncidentDetail
from trustgrid.api.schemas_response import RunAction, RunDetail
from trustgrid.incidents.exfil import EXFILTRATION
from trustgrid.reporting.advice import advice_for
from trustgrid.reporting.document import Block, Document, Heading, Item, Section

MOST = 400  # lines of one list; a report is for reading, and the app has them all
MOST_NAMES = 50
MOST_LETTERS = 2000  # of one entry; a resolution is never longer
MOST_OF_ALL = 100_000  # letters of all entries of a list: a PDF of more takes minutes to make
_OF_A_RUN = re.compile(r"RUN-\d{4,}\b")  # a note TRUSTGRID wrote for a playbook run
_OVER = ("contained", "closed")
_STILL = {  # how the report says what is not over
    "open": "still open",
    "investigating": "still being investigated",
    "contained": "contained but not closed",
}
# Nothing but the text of the resolution says it, so it has to begin with that.
_FALSE_ALARM = re.compile(
    r"\s*((this|it) (is|was) )?(an? )?false[ -](positive|alarm)\b", re.IGNORECASE
)
_LABELS = {
    "data_extortion": "data theft with extortion",
    "ransomware": "ransomware",
    "fast_exfiltration": "very fast data theft",
}
_RUN = {
    "waiting_approval": "waiting for approval",
    "running": "still running",
    "done": "done",
    "failed": "failed",
    "blocked": "blocked, nothing was done",
    "rejected": "rejected, nothing was done",
    "rolled_back": "undone",
}
_STEP = {
    "waiting": "not started",
    "running": "still running",
    "done": "done",
    "no_change": "nothing to change",
    "skipped": "skipped",
    "failed": "failed",
    "timed_out": "took too long, so the result is not known",
    "planned": "would be done",
}


_TRIED = ("running", "done", "failed", "timed_out")  # steps that reached for the system


@dataclass(frozen=True)
class Standing:
    """What the report needs of an alert that nobody dismissed. A copy: reading a stored row again
    would take a database connection while the report is being made."""

    rule_id: str
    rule_name: str
    tactic: str | None
    message: str
    targets: Sequence[str]  # what its events were aimed at


def standing_of(alert: Any) -> Standing:
    return Standing(
        rule_id=alert.rule_id,
        rule_name=alert.rule_name,
        tactic=alert.tactic,
        message=alert.message,
        targets=tuple(str(t) for t in alert.evidence.get("targets", ())),
    )


@dataclass(frozen=True)
class Case:
    """Everything the report is made from, already limited to what its reader may see."""

    incident: IncidentDetail
    organization: str
    detected_at: datetime  # when the condition of a rule was first met, by the time of the events
    raised_at: datetime  # when TRUSTGRID raised the first alert; later when logs came late
    standing: Sequence[Standing]  # every alert that was not dismissed; the incident has only some
    links: Sequence[str]  # why its alerts are one incident
    accounts: Sequence[str]
    devices: Sequence[str]
    addresses: Sequence[str]
    runs: Sequence[RunDetail] | None  # oldest first; None: the reader may not see runs
    made_at: datetime
    made_by: str
    older_runs: int = 0  # how many are not in `runs`
    more_names: bool = False  # an alert keeps only its first events, so it can miss some names


def _when(at: datetime) -> str:
    return f"{at:%Y-%m-%d %H:%M} UTC"


def _long(minutes: float) -> str:
    whole = round(minutes)
    if whole < 1:
        return "under a minute"
    parts = [(whole // 1440, "day"), (whole % 1440 // 60, "hour"), (whole % 60, "minute")]
    return " ".join(f"{n} {unit}{'' if n == 1 else 's'}" for n, unit in parts if n)


def _between(start: datetime, end: datetime) -> str:
    return _long((end - start).total_seconds() / 60)


def _after(start: datetime | None, end: datetime, what: str) -> str:
    if start is None or end < start:
        return _when(end)
    return f"{_when(end)}, {_between(start, end)} after {what}"


def _raised_later(case: Case) -> bool:
    """Whether the logs were looked at noticeably later than what they tell of."""
    return case.raised_at - case.detected_at >= timedelta(minutes=1)


def _ended(text: str) -> str:
    return text if text.endswith((".", "!", "?")) else f"{text}."


def _cut(text: str, entries: int) -> str:
    """What fits of one of so many entries. Each may have at least 250 letters."""
    return _cut_at(text, min(MOST_LETTERS, MOST_OF_ALL // max(1, min(entries, MOST))))


def _cut_at(text: str, most: int) -> str:
    if len(text) <= most:
        return text
    return f"{text[:most]} ... (cut here; the whole text is in TRUSTGRID)"


def _fitted(items: Sequence[Item]) -> list[Item]:
    """Names and messages come from logs, and hundreds of very long ones would make a PDF that
    takes minutes. So when a list is that long, its long texts are cut and the others stay."""
    texts = [t for i in items for t in (i.text, *i.more)]
    if sum(map(len, texts)) <= 2 * MOST_OF_ALL:
        return list(items)
    most = max(60, 2 * MOST_OF_ALL // len(texts))
    return [
        replace(i, text=_cut_at(i.text, most), more=tuple(_cut_at(t, most) for t in i.more))
        for i in items
    ]


def _many(n: int, one: str) -> str:
    return f"{n} {one}{'' if n == 1 else 's'}"


def _capped(items: Sequence[Item], what: str) -> list[Item]:
    """The first and the last of a very long list, and how many are between them."""
    if len(items) <= MOST:
        return _fitted(items)
    half = MOST // 2
    gap = Item(f"{len(items) - 2 * half} more {what} are left out here. TRUSTGRID has them all.")
    return _fitted([*items[:half], gap, *items[-half:]])


def _names(lead: str, names: Sequence[str], none: str) -> Item:
    shown = ", ".join(names[:MOST_NAMES])
    if len(names) > MOST_NAMES:
        shown += f" and {len(names) - MOST_NAMES} more"
    return Item(shown or none, f"{lead}:")


def _was_nothing(incident: IncidentDetail) -> bool:
    """Whether it was closed as a false positive."""
    return incident.status == "closed" and bool(_FALSE_ALARM.match(incident.resolution or ""))


def _by(entry: IncidentActivity) -> str:
    return f" (by {entry.author_email})" if entry.author_email else ""


def _of_a_run(entry: IncidentActivity) -> bool:
    return entry.kind == "note" and _OF_A_RUN.match(entry.text) is not None


def build_report(case: Case) -> Document:
    incident = case.incident
    title = f"Incident report {incident.reference}"
    return Document(
        title=title,
        warnings=_warnings(incident),
        facts=_facts(case),
        sections=[
            Section("Summary", _summary(case)),
            Section("Timeline", _timeline(case)),
            Section("Impact", _impact(case)),
            Section("Actions taken", _actions(case)),
            Section("Recommendations", _recommendations(case)),
            Section("Evidence", _evidence(incident)),
        ],
    )


def _warnings(incident: IncidentDetail) -> list[Item]:
    found = []
    if incident.status != "closed":
        found.append(
            Item(f"The incident is {_STILL[incident.status]}. What is written here can still "
                 "change.", "Not final.")
        )  # fmt: skip
    if _was_nothing(incident):
        found.append(
            Item("It was closed as one, so read this as what the rules saw and not as an attack.",
                 "False positive.")
        )  # fmt: skip
    if incident.synthetic:
        found.append(Item("This incident was generated for a demo. It never happened.", "Made up."))
    return found


def _facts(case: Case) -> list[Item]:
    i = case.incident
    severity: str = i.severity
    if i.severity != i.base_severity:
        severity += f" (raised from {i.base_severity} because several surfaces are involved)"
    not_contained = "not contained"
    if i.status == "closed":
        not_contained = (
            "there was nothing to contain" if _was_nothing(i) else "never marked as contained"
        )
    return [
        Item(i.title, "Title:"),
        Item(case.organization, "Organization:"),
        Item(i.status, "Status:"),
        Item(severity, "Severity:"),
        Item(i.assignee_email or "nobody", "Assigned to:"),
        Item(_when(i.opened_at), "Opened:"),
        Item(_when(i.contained_at) if i.contained_at else not_contained, "Contained:"),
        Item(_when(i.closed_at) if i.closed_at else "not closed", "Closed:"),
        Item(f"{_when(case.made_at)}, by {case.made_by}", "Report made:"),
    ]


def _summary(case: Case) -> list[Block]:
    i = case.incident
    seen = [s.label for s in i.surface_coverage if s.seen]
    text = f"{_many(i.alert_count, 'alert')}, from {_when(i.first_seen)} to {_when(i.last_seen)}"
    text += f", on: {', '.join(seen)}." if seen else "."
    blocks: list[Block] = [text]
    if i.labels:
        what = " and ".join(_LABELS[label] for label in i.labels)
        looked = "The rules took it for" if _was_nothing(i) else "It looks like"
        blocks.append(f"{looked} {what}.")
    if case.links:
        blocks += ["Why these alerts are one incident:", [Item(link) for link in case.links]]
    if i.resolution:
        blocks.append(f"How it ended: {i.resolution}")
    return blocks


def _timeline(case: Case) -> list[Block]:
    i = case.incident
    entries: list[tuple[datetime, str]] = []
    for a in i.alerts:
        text = f"{a.rule_name} ({a.rule_id}, {a.severity}). {a.message}"
        if a.status == "dismissed":
            text += ". Dismissed as not part of the attack"
        entries.append((a.first_seen, text))
    if i.compromised_at:
        entries.append((i.compromised_at, "First sign of the compromise"))
    if i.exfiltrated_at:
        entries.append((i.exfiltrated_at, "Data left"))
    if _raised_later(case):
        entries.append((case.detected_at, "The condition of a rule was met for the first time"))
    entries.append((case.raised_at, "TRUSTGRID raised the first alert"))
    for e in i.activity:
        # What people wrote and decided is under "Actions taken"; here is what moved the incident.
        ours = e.kind == "alert" and not e.author_email
        if e.kind in ("created", "status") or ours or _of_a_run(e):
            entries.append((e.at, f"{_cut(e.text, len(i.activity))}{_by(e)}"))
    entries.sort(key=lambda entry: entry[0])
    blocks: list[Block] = ["All times are in UTC, oldest first."]
    if i.alert_count > len(i.alerts):
        blocks.append(f"Only the {len(i.alerts)} most urgent of {i.alert_count} alerts are here.")
    blocks.append(_capped([Item(text, f"{at:%Y-%m-%d %H:%M}") for at, text in entries], "entries"))
    return blocks


def _impact(case: Case) -> list[Block]:
    i = case.incident
    who = [
        _names("Accounts", case.accounts, "none named in the alerts"),
        _names("Devices", case.devices, "none named in the alerts"),
        _names("Addresses it came from", case.addresses, "none named in the alerts"),
    ]
    if case.more_names:
        who.append(Item("There can be more names: an alert keeps only the first of its events."))
    theft = [a for a in case.standing if a.tactic == EXFILTRATION]
    data: list[Item] = []
    for a in theft:
        more = (f"Named in it: {', '.join(a.targets)}",) if a.targets else ()
        data.append(Item(a.message, f"{a.rule_name}:", more))
    times = [Item(f"{_when(i.first_seen)} to {_when(i.last_seen)}", "Activity seen:")]
    first_sign = "the first sign of it"
    if _raised_later(case):
        times.append(
            Item(_after(i.compromised_at, case.detected_at, first_sign),
                 "Condition of a rule first met:")
        )  # fmt: skip
    times.append(Item(_after(i.compromised_at, case.raised_at, first_sign), "First alert raised:"))
    if i.contained_at:
        times.append(
            Item(_after(case.raised_at, i.contained_at, "the first alert was raised"), "Contained:")
        )
    if i.time_to_exfil_minutes is not None:
        text = f"{_long(i.time_to_exfil_minutes)} after the first sign of the compromise"
        if i.faster_than_benchmark:
            text += ", which is faster than 72 minutes, the fastest quarter of attacks"
        times.append(Item(text, "Data left:"))
    blocks: list[Block] = [Heading("Accounts and devices"), who, Heading("Data that left")]
    if data:
        blocks.append(_capped(data, "alerts"))
    elif i.exfiltrated_at:
        blocks.append(
            f"Data left at {_when(i.exfiltrated_at)}. No alert that still stands says what it was."
        )
    else:
        blocks.append(
            "No alert says that data left. That is not proof that none did: see the surfaces "
            "without logs below."
            if _blind(i)
            else "No alert says that data left."
        )
    blocks += [Heading("Times"), times, Heading("Surfaces"), _surfaces(i)]
    return blocks


def _blind(incident: IncidentDetail) -> list[str]:
    return [s.label for s in incident.surface_coverage if not s.seen and not s.logs]


def _surfaces(incident: IncidentDetail) -> list[Item]:
    seen = [s.label for s in incident.surface_coverage if s.seen]
    quiet = [s.label for s in incident.surface_coverage if s.logs and not s.seen]
    return [
        _names("Involved", seen, "none"),
        _names("Had logs, and nothing of this incident in them", quiet, "none"),
        _names("No logs, so nobody can say", _blind(incident), "none"),
    ]


def _step(action: RunAction) -> str:
    target = f" on {action.target}" if action.target else ""
    text = f"{action.name}{target}: {_STEP[action.status]}"
    if action.reason:
        text += f" ({action.reason})"
    if action.rollback == "done":
        text += ". Undone afterwards"
    elif action.rollback == "failed":
        text += ". Undoing it failed"
        if action.rollback_reason:
            text += f" ({action.rollback_reason})"
    elif action.target_kind == "none":  # a message: nothing that could be undone
        pass
    elif action.rollback == "irreversible" or (action.status == "done" and not action.reversible):
        text += ". It cannot be undone"
    return text


def _where(run: RunDetail) -> str:
    tried = any(a.status in _TRIED or a.rollback in ("done", "failed") for a in run.actions)
    if run.live and tried:
        return "It acted on real systems."
    if run.live:
        return "It was meant for real systems; nothing was done there."
    if tried:
        return "It worked on the simulated systems only: no real system was changed."
    return "It was meant for the simulated systems only: no real system was changed."


def _run(run: RunDetail) -> Item:
    lead = f"{run.reference} {run.playbook_name}:"
    asked = "started by itself" if run.started_by_rule else f"asked for by {run.requested_by}"
    if run.dry_run:
        text = f"dry run, nothing was changed. It was {asked} at {_when(run.created_at)}."
    else:
        text = f"{_RUN[run.status]}. It was {asked} at {_when(run.created_at)}"
        if run.decided_by:
            word = "rejected" if run.status == "rejected" else "approved"
            text += f" and {word} by {run.decided_by}"
        text += f". {_where(run)}"
    if run.decision_reason:
        text += f" Reason: {_ended(run.decision_reason)}"
    if run.blocked_reasons:
        text += f" Reasons against it: {_ended('; '.join(run.blocked_reasons))}"
    steps = [_step(a) for a in run.actions]
    if len(steps) > MOST_NAMES:
        steps = [*steps[:MOST_NAMES], f"And {len(steps) - MOST_NAMES} more steps"]
    return Item(text, lead, tuple(steps))


def _actions(case: Case) -> list[Block]:
    blocks: list[Block] = [Heading("Playbook runs")]
    if case.runs is None:
        blocks.append("Left out: your role may not see playbook runs.")
    elif case.runs:
        if case.older_runs:
            blocks.append(
                f"{case.older_runs} older runs are left out here. TRUSTGRID has them all."
            )
        blocks.append(_fitted([_run(r) for r in case.runs]))
    else:
        blocks.append("No playbook was run.")
    people = [e for e in case.incident.activity if e.author_email]
    notes = [e for e in people if e.kind == "note" and not _of_a_run(e)]
    decisions = [e for e in people if e.kind not in ("note", "created")]
    yet = "" if case.incident.status == "closed" else " yet"
    for heading, entries, none in (
        ("Decisions", decisions, f"Nobody has decided anything{yet}."),
        ("Notes", notes, "There are no notes."),
    ):
        blocks.append(Heading(heading))
        many = len(entries)
        listed = [Item(f"{_cut(e.text, many)}{_by(e)}", f"{e.at:%Y-%m-%d %H:%M}") for e in entries]
        blocks.append(_capped(listed, "entries") if listed else none)
    return blocks


def _left_to_do(case: Case) -> list[Item]:
    """What this very incident still needs, whatever its rules say."""
    i = case.incident
    found = []
    waiting = [r.reference for r in case.runs or () if r.status == "waiting_approval"]
    if waiting:
        found.append(Item(f"Approve or reject what is waiting: {', '.join(waiting)}."))
    for r in case.runs or ():
        if r.dry_run:
            continue
        for a in r.actions:
            on = f" on {a.target}" if a.target else ""
            if a.rollback == "failed":
                found.append(Item(f"Undo by hand what {r.reference} could not: {a.name}{on}."))
            elif a.rollback != "done" and a.status in ("failed", "timed_out"):
                found.append(
                    Item(f"Check, and do by hand if needed, what {r.reference} could not: "
                         f"{a.name}{on}.")
                )  # fmt: skip
    if i.status not in _OVER:
        found.append(Item(f"Contain the incident: it is {_STILL[i.status]}."))
    return found


def _recommendations(case: Case) -> list[Block]:
    items = _capped(_left_to_do(case), "steps")
    false_alarm = _was_nothing(case.incident)
    if false_alarm:
        if rules := dict.fromkeys(f"{a.rule_id} {a.rule_name}" for a in case.standing):
            items.append(
                Item("If this is normal here, put it on the reference list that the rule asks, or "
                     "change the rule, so that it does not come back.",
                     more=(f"Raised by: {', '.join(rules)}",))
            )  # fmt: skip
    else:
        for text, because in advice_for(case.standing):
            items.append(Item(text, more=(f"Because of: {', '.join(because)}",)))
    if blind := _blind(case.incident):
        items.append(
            Item(f"Connect logs for: {', '.join(blind)}. Without them nobody can say whether "
                 "anything happened there.")
        )  # fmt: skip
    if not case.standing:
        none = "No alert is left standing, so no rule gives a reason to act."
        return [none, items] if items else [none]
    if false_alarm:
        none = (
            "The incident was closed as a false positive, so there is nothing to stop or to repair."
        )
        return [none, items]
    lead = "In the order they are worth doing. They follow from the rules that fired."
    if case.incident.status == "contained":
        lead += " The incident is contained, so some of this may be done already."
    elif case.incident.status == "closed":
        lead += " The incident is closed, so take this as a list to check: was each of them done?"
    return [lead, items]


def _evidence(incident: IncidentDetail) -> list[Block]:
    if not incident.evidence:
        return ["No events were kept as evidence."]
    items = []
    for e in incident.evidence:
        target = f" on {e.target}" if e.target else ""
        more = [f"Event {e.event_id}"] if e.event_id else []
        if e.note:
            more.append(f"Note: {e.note}")
        more.append(f"Kept by {e.added_by or 'TRUSTGRID'} at {_when(e.added_at)}")
        items.append(
            Item(f"{e.actor}: {e.action.replace('_', ' ')}{target}, {e.outcome}. "
                 f"From {e.source_id} ({e.source_type.replace('_', ' ')}).",
                 f"{e.ts:%Y-%m-%d %H:%M:%S}", tuple(more))
        )  # fmt: skip
    return [f"{_many(len(items), 'event')} kept, oldest first.", _capped(items, "events")]
