"""Events and shortcuts for the tests of the shipped detection rules (Sprint 4)."""

from datetime import UTC, datetime, timedelta
from functools import cache
from itertools import count
from pathlib import Path
from typing import Any

from trustgrid.detect.engine import Alert, DetectEvent, evaluate
from trustgrid.detect.lists import ListEntry, ReferenceLists
from trustgrid.detect.rule import AnyRule
from trustgrid.detect.store import RuleStore

BUILTIN = Path(__file__).parent.parent.parent / "src" / "trustgrid" / "detect" / "builtin"
T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)  # a Tuesday
MB = 1024 * 1024
_numbers = count()


@cache
def rules() -> dict[str, AnyRule]:
    entries, problems = RuleStore(BUILTIN).current()
    assert problems == []
    return {e.rule.id: e.rule for e in entries}


def at(**span: float) -> datetime:
    return T0 + timedelta(**span)


def ev(when: datetime, action: str, who: str = "ann@corp.example", **fields: Any) -> DetectEvent:
    base: dict[str, Any] = {
        "id": f"e{next(_numbers):07d}",
        "ts": when,
        "source_type": "idp",
        "source_id": "log-1",
        "surface": "identity",
        "actor_id": who,
        "actor_name": who,
        "actor_type": "human",
        "action": action,
        "outcome": "success",
    }
    attributes = fields.pop("attributes", {})
    return DetectEvent(**{**base, **fields}, attributes=attributes)


def process(when: datetime, image: str, command: str = "", who: str = "CORP\\ann", **more: Any):  # type: ignore[no-untyped-def]
    """As Sysmon logs it: the outcome is not known."""
    device = more.pop("device_id", "ws-ann")
    attributes = {"image": image, "command_line": command or image, **more}
    return ev(
        when, "process_create", who, source_type="endpoint", device_id=device,
        outcome="unknown", attributes=attributes,
    )  # fmt: skip


def web(when: datetime, method: str, url: str, who: str = "ann", **attributes: Any) -> DetectEvent:
    domain = url.split("/")[2]
    return ev(
        when, method, who, source_type="proxy", target_id=url,
        attributes={"domain": domain, **attributes},
    )  # fmt: skip


def fire(rule_id: str, events: list[DetectEvent], **lists: Any) -> list[Alert]:
    """The alerts of one shipped rule. A list is given as values or as entries."""
    known = {
        name: [v if isinstance(v, ListEntry) else ListEntry(v) for v in values]
        for name, values in lists.items()
    }
    found = evaluate(rules()[rule_id], events, lists=ReferenceLists(known))
    for alert in found:
        assert len(alert.all_event_ids) == alert.count == len(set(alert.all_event_ids))
        assert alert.event_ids == alert.all_event_ids[:25]
    return found
