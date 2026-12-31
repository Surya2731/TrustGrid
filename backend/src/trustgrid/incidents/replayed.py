"""The incidents and DR-029 of a replay, which stores nothing (TEL-08, PLT-04). Pure code."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from trustgrid.detect.engine import EVIDENCE_EVENTS, Alert, DetectEvent
from trustgrid.incidents.chain import chain_text
from trustgrid.incidents.correlate import Item, correlate, opens_incident
from trustgrid.incidents.exfil import COMPOSITE, EXFILTRATION, Chain, find_chain
from trustgrid.incidents.people import Directory, Keys


@dataclass(frozen=True)
class _Replayed:
    """An alert of the engine with what a stored one has besides."""

    alert: Alert
    surfaces: tuple[str, ...]
    status: str = "open"

    @property
    def rule_id(self) -> str:
        return self.alert.rule_id

    @property
    def technique(self) -> str:
        return self.alert.technique

    @property
    def tactic(self) -> str | None:
        return self.alert.tactic or None

    @property
    def first_seen(self) -> datetime:
        return self.alert.first_seen

    @property
    def onset_at(self) -> datetime:
        return self.alert.onset_at

    @property
    def fired_at(self) -> datetime:
        return self.alert.fired_at


@dataclass(frozen=True)
class ReplayedIncident:
    alerts: tuple[Alert, ...]
    findings: tuple[_Replayed, ...]  # for `labels_of` and `speed_of`
    chain: Alert | None  # DR-029, in the shape of the other alerts


def replayed_incidents(
    alerts: Sequence[Alert],
    events: Sequence[DetectEvent],
    window: timedelta,
    directory: Directory | None = None,
) -> list[ReplayedIncident]:
    """The incidents these alerts would open, for a replay that stores nothing. Alerts and events
    must be of one organization. Without a directory a person is known by login only, so accounts
    that only the inventory ties together stay apart."""
    by_id = {e.id: e for e in events}
    keys = Keys(directory or Directory(), events)
    found: dict[str, _Replayed] = {}
    items = []
    for n, alert in enumerate(alerts):
        mine = [by_id[i] for i in alert.all_event_ids or alert.event_ids if i in by_id]
        surfaces = tuple(sorted({e.surface for e in mine}))
        found[str(n)] = _Replayed(alert, surfaces)
        items.append(
            Item(str(n), frozenset(keys.of(mine)), alert.first_seen, alert.last_seen,
                 alert.severity, surfaces)
        )  # fmt: skip
    out = []
    for group in correlate(items, window):
        if not opens_incident(group.items):
            continue
        members = [found[i.id] for i in group.items]
        chain = find_chain(members)
        out.append(
            ReplayedIncident(
                tuple(m.alert for m in members),
                tuple(members),
                None if chain is None else _as_alert(members, chain),
            )
        )
    return out


def _as_alert(members: Sequence[_Replayed], chain: Chain) -> Alert:
    thief = min((m for m in members if m.tactic == EXFILTRATION), key=lambda m: m.fired_at).alert
    ids = tuple(dict.fromkeys(i for m in members for i in m.alert.all_event_ids))
    return Alert(
        rule_id=COMPOSITE.id,
        rule_name=COMPOSITE.name,
        severity=COMPOSITE.severity,
        technique=COMPOSITE.technique,
        entity=thief.entity,
        fired_at=chain.fired_at,
        first_seen=chain.first_seen,
        last_seen=chain.fired_at,
        count=len(ids),
        event_ids=ids[:EVIDENCE_EVENTS],
        message=chain_text(thief.entity, chain),
        evidence={"minutes_to_exfiltration": chain.minutes},
        all_event_ids=ids,
    )
