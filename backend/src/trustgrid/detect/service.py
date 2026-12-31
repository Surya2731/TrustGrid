"""Run the rules that are on over the events in the database (TEL-05).

Events are grouped by organization first: two organizations can both have an account named
`admin`, and ten failed logins split five and five between them are not a brute force. Alerts are
computed when asked for and not stored: change a rule and the next look is already new.
"""

from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import Session

from trustgrid.db.repositories import EventRepository, RuleSettingRepository
from trustgrid.detect.engine import Alert, DetectEvent, Timeline, evaluate
from trustgrid.detect.lists import NO_LISTS, ReferenceLists
from trustgrid.detect.loader import AnyRule
from trustgrid.detect.needs import needs_of
from trustgrid.detect.settings import EffectiveRule, RuleSetting, effective
from trustgrid.detect.store import RuleEntry


@dataclass(frozen=True)
class RuleView:
    entry: RuleEntry
    state: EffectiveRule


@dataclass(frozen=True)
class OrgAlert:
    organization_id: str
    alert: Alert
    rule_version: str


@dataclass(frozen=True)
class RunResult:
    alerts: list[OrgAlert]
    scanned: int
    truncated: bool


def views(session: Session, entries: Sequence[RuleEntry]) -> list[RuleView]:
    settings = RuleSettingRepository(session).all()
    return [
        RuleView(
            e,
            effective(e.rule, RuleSetting(*settings[e.rule.id]) if e.rule.id in settings else None),
        )
        for e in entries
    ]


def run_rules(
    session: Session,
    rules: Sequence[tuple[AnyRule, str]],
    since: datetime,
    until: datetime,
    max_events: int,
    *,
    lists: Callable[[str], ReferenceLists] = lambda _: NO_LISTS,
) -> RunResult:
    """Alerts the given (rule, version) pairs raise for events from `since` to `until`. The caller
    passes only the rules that are on. `lists` gives the reference lists of one organization (see
    reference.lists_by_organization); without it only the built-in values are known."""
    if not rules:
        return RunResult([], 0, False)
    read = EventRepository(session).for_rules(
        since, until, max_events, needs_of(rule for rule, _ in rules)
    )
    by_org: dict[str, list[DetectEvent]] = defaultdict(list)
    for organization_id, event in read.rows:
        by_org[organization_id].append(event)
    alerts: list[OrgAlert] = []
    for organization_id, found_events in by_org.items():
        events = Timeline(found_events, first=read.first_times(organization_id))
        known = lists(organization_id)
        for rule, version in rules:
            alerts.extend(
                OrgAlert(organization_id, alert, version)
                for alert in evaluate(
                    rule, events, report_from=since, lists=known, start=read.starts.get(rule.id)
                )
            )
    alerts.sort(key=lambda a: (a.alert.fired_at, a.organization_id, a.alert.rule_id))
    return RunResult(alerts, len(read.rows), bool(read.cut))
