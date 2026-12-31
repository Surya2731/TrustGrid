"""Replay a scenario through the real rules (PLT-04).

The scenario and the ordinary activity of a small company around it go into a database in memory
that is thrown away afterwards. Detection then runs as it does for a customer: the same query, the
same engine, and reference lists worked out from the same inventory. Nothing is stored and nothing
of the caller's data is read.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from functools import cache

from pydantic import SecretStr
from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.datagen.generator import END, START, generate, run_script
from trustgrid.datagen.loader import load_into_database
from trustgrid.datagen.scenarios import CATALOG, REGISTRY, ScenarioCard
from trustgrid.db.base import Base
from trustgrid.db.exposure_repository import PERSON_REGISTERED
from trustgrid.db.repositories import EventRepository
from trustgrid.db.session import create_db_engine, make_session_factory
from trustgrid.db.tenancy import scope_session
from trustgrid.detect.engine import Alert, DetectEvent
from trustgrid.detect.reference import reference_lists
from trustgrid.detect.rule import AnyRule
from trustgrid.detect.service import run_rules
from trustgrid.incidents.correlate import incident_severity
from trustgrid.incidents.describe import group_field, name_of
from trustgrid.incidents.exfil import COMPOSITE, labels_of, speed_of
from trustgrid.incidents.people import Directory
from trustgrid.incidents.priority import severity_of
from trustgrid.incidents.replayed import ReplayedIncident, replayed_incidents
from trustgrid.scenarios.estate import write_inventory
from trustgrid.scenarios.scoring import Judged, Score, score
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID

SEED, PROFILE = 42, "small"
Rules = Sequence[tuple[AnyRule, str]]


@dataclass(frozen=True)
class ReplayedAlert:
    alert: Alert
    detection: str
    true: bool
    minutes: float  # after the first attack event, or after the first event of a benign week


@dataclass(frozen=True)
class Case:
    """An incident that the alerts would open."""

    rules: tuple[str, ...]
    severity: str
    surfaces: tuple[str, ...]
    labels: tuple[str, ...]
    minutes_to_exfiltration: float | None
    attack: bool  # it holds at least one attack event


@dataclass(frozen=True)
class Replay:
    scenario_id: str
    benign: bool
    events: int
    alerts: list[ReplayedAlert]  # oldest first
    incidents: list[Case]  # that these alerts would open
    score: Score

    @property
    def passed(self) -> bool:
        return self.score.passed(benign=self.benign)


@dataclass(frozen=True)
class Description:
    id: str
    card: ScenarioCard
    expected: tuple[str, ...]
    surfaces: tuple[str, ...]  # of the attack; of everything when there is none


@cache
def describe_all() -> tuple[Description, ...]:
    """What the scenarios are. They never change while the program runs."""
    found = []
    for scenario_id, card in CATALOG.items():
        script = run_script(scenario_id)
        events = script.attack_events or script.benign_events
        surfaces = tuple(sorted({e.surface.value for e in events}))
        rules = tuple(sorted(script.expected["rules"]))
        found.append(Description(scenario_id, card, rules, surfaces))
    return tuple(found)


def detection_of(rule: AnyRule) -> str:
    """The row of the plan; a rule somebody wrote themselves goes by its own id."""
    return rule.detection_id or rule.id


def _settings() -> Settings:
    """The product's defaults. Nothing is signed or encrypted with this secret."""
    return Settings(jwt_secret=SecretStr("scenario-replay-" + "x" * 32), db_url="sqlite://")


def _named(alert: Alert, rule: AnyRule, by_id: Mapping[str, DetectEvent]) -> Alert:
    """The alert with the name a stored one has (`label_of`) in place of the id a log has for it.
    People who share a fingerprint are named by their references: a hash says nothing."""
    if alert.entity == "*":
        return alert
    events = [by_id[i] for i in alert.all_event_ids or alert.event_ids if i in by_id]
    who = name_of(rule, alert.entity, events)
    if (group_field(rule) or "").startswith("attributes.") and events:
        people = sorted({e.target_id or "" for e in events})
        if all(people) and len(people) <= 3 and {e.action for e in events} == {PERSON_REGISTERED}:
            who = " and ".join(people)
    return replace(alert, entity=who, message=alert.message.replace(alert.entity, who))


def _incidents(
    session: Session, alerts: list[Alert], events: list[DetectEvent], settings: Settings
) -> list[ReplayedIncident]:
    return replayed_incidents(
        alerts,
        events,
        timedelta(minutes=settings.incident_window_minutes),
        Directory.load(session, settings),
    )


def _case(incident: ReplayedIncident, attack: set[str]) -> Case:
    alerts = [*incident.alerts, *([incident.chain] if incident.chain else [])]
    surfaces = {s for f in incident.findings for s in f.surfaces}
    return Case(
        rules=tuple(sorted({a.rule_id for a in alerts})),
        severity=incident_severity([a.severity for a in alerts], surfaces)[0],
        surfaces=tuple(sorted(surfaces)),
        labels=tuple(labels_of(incident.findings)),
        minutes_to_exfiltration=speed_of(incident.findings).minutes,
        attack=any(not attack.isdisjoint(a.all_event_ids) for a in alerts),
    )


def replay(
    scenario_id: str, rules: Rules, *, settings: Settings | None = None, seed: int = SEED
) -> Replay:
    """`rules` are those that are on. Raises KeyError for an unknown scenario."""
    script = run_script(scenario_id)
    dataset = generate(seed=seed, profile=PROFILE, scenario=scenario_id)
    attack = {i for i, label in dataset.labels.items() if label == "attack"}
    settings = settings or _settings()
    engine = create_db_engine("sqlite://")
    try:
        Base.metadata.create_all(engine)
        with make_session_factory(engine)() as session:
            scope_session(session, DEFAULT_ORGANIZATION_ID)
            own = {i.id for i in script.identities}  # written with their roles and keys below
            others = [i for i in dataset.identities if i.id not in own]
            load_into_database(session, replace(dataset, identities=others))
            session.flush()
            write_inventory(session, script, timedelta(0), lambda i: i, END)
            session.flush()
            since = min(e.ts for e in dataset.events) - timedelta(seconds=1)
            result = run_rules(
                session, rules, since, END, settings.detect_max_events,
                lists=lambda org: reference_lists(session, settings, org, END),
            )  # fmt: skip
            rows, _ = EventRepository(session).for_detection(
                START - timedelta(days=1), END + timedelta(days=1), settings.detect_max_events
            )
            events = [event for _, event in rows]
            by_id = {e.id: e for e in events}
            by_rule = {rule.id: rule for rule, _ in rules}
            # As in the list of alerts, where "info" is stored as low.
            alerts = [
                replace(
                    _named(a.alert, by_rule[a.alert.rule_id], by_id),
                    severity=severity_of(a.alert.severity),
                )
                for a in result.alerts
            ]
            incidents = _incidents(session, alerts, events, settings)
    finally:
        engine.dispose()
    # DR-029 is about a whole incident, so it comes after the rules.
    alerts += [i.chain for i in incidents if i.chain is not None]
    alerts.sort(key=lambda a: (a.fired_at, a.rule_id, a.entity))
    origin: datetime = min(
        (e.ts for e in dataset.events if e.id in attack), default=dataset.events[0].ts
    )
    names = {rule.id: detection_of(rule) for rule, _ in rules} | {COMPOSITE.id: COMPOSITE.id}
    replayed = [
        ReplayedAlert(
            alert, names[alert.rule_id], not attack.isdisjoint(alert.all_event_ids),
            round((alert.fired_at - origin).total_seconds() / 60, 1),
        )
        for alert in alerts
    ]  # fmt: skip
    return Replay(
        scenario_id=scenario_id,
        benign=CATALOG[scenario_id].benign,
        events=len(dataset.events),
        alerts=replayed,
        incidents=[_case(i, attack) for i in incidents],
        score=score(
            [Judged(a.detection, a.alert.severity, a.true) for a in replayed],
            script.expected["rules"],
            benign=CATALOG[scenario_id].benign,
        ),
    )


def replay_all(rules: Rules, *, seed: int = SEED) -> list[Replay]:
    return [replay(scenario_id, rules, seed=seed) for scenario_id in REGISTRY]
