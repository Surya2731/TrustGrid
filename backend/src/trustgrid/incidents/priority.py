"""How urgent an alert or an incident is (TEL-09). Pure code.

0 to 100, and always the sum of the reasons shown with it, so a person can check the number. The
four parts can never add up to more than 100: severity (up to 50), a privileged account (20),
actions that look like data leaving (20) and more than one surface (10).
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any

SEVERITIES = ("low", "medium", "high", "critical")
RANK = {name: i for i, name in enumerate(SEVERITIES)}
_SEVERITY_POINTS = {"low": 10, "medium": 25, "high": 40, "critical": 50}
_PRIVILEGED = 20
_LEAVING = 20
_PER_SURFACE = 5
_MAX_SURFACE = 10
# For the people who read the list: why a low alert can stand above a critical one.
HOW_IT_IS_RANKED = (
    "Priority is not severity. It starts with the severity of the rule "
    f"(low {_SEVERITY_POINTS['low']}, medium {_SEVERITY_POINTS['medium']}, "
    f"high {_SEVERITY_POINTS['high']}, critical {_SEVERITY_POINTS['critical']}) and adds "
    f"{_PRIVILEGED} for a privileged account, {_LEAVING} when data may be leaving and up to "
    f"{_MAX_SURFACE} for more than one surface. So a low alert with all of these comes before a "
    "critical one with none."
)

# Words in an action that mean data was taken out, whatever the count.
_TAKING = frozenset({"export", "exported", "download", "downloaded", "exfiltration"})
# Words that mean data was read: ordinary one by one, a warning in bulk.
_READING = frozenset({"get", "read", "view", "copy", "search"})
BULK_READS = 50


@dataclass(frozen=True)
class Reason:
    kind: str  # severity, identity, data or surfaces
    text: str
    points: int

    def stored(self) -> dict[str, Any]:
        return asdict(self)


def severity_of(rule_severity: str) -> str:
    """Rules may also say `info`; alerts have four levels, so that is a low one."""
    return rule_severity if rule_severity in RANK else "low"


def data_leaving(actions: Iterable[str], count: int) -> str | None:
    """The action that looks like exfiltration, or None."""
    for action in sorted(set(actions)):
        words = set(action.split("_"))
        if words & _TAKING or (words & _READING and count >= BULK_READS):
            return action
    return None


def _surfaces(surfaces: Sequence[str]) -> list[Reason]:
    names = sorted(set(surfaces))
    points = min((len(names) - 1) * _PER_SURFACE, _MAX_SURFACE)
    if points <= 0:
        return []
    return [Reason("surfaces", f"Seen on {len(names)} surfaces: {', '.join(names)}", points)]


def score(
    severity: str,
    *,
    privileged: str | None,
    known_account: bool,
    actions: Iterable[str],
    count: int,
    surfaces: Sequence[str],
) -> list[Reason]:
    """The reasons of one alert. Its priority is the sum of their points. `privileged` is the
    evidence that the account is privileged; an account we do not know says so and gets nothing."""
    found = [Reason("severity", f"Severity of the rule: {severity}", _SEVERITY_POINTS[severity])]
    if privileged:
        found.append(Reason("identity", f"A privileged account: {privileged}", _PRIVILEGED))
    elif not known_account:
        found.append(
            Reason("identity", "No single known identity, so its privileges are unknown", 0)
        )
    if (action := data_leaving(actions, count)) is not None:
        found.append(
            Reason(
                "data",
                f"Data may be leaving: {count} events, among them {action.replace('_', ' ')}",
                _LEAVING,
            )
        )
    return [*found, *_surfaces(surfaces)]


def total(reasons: Iterable[Reason]) -> int:
    return min(100, sum(r.points for r in reasons))


def incident_priority(
    severity: str, reasons: Iterable[Sequence[Mapping[str, Any]]], surfaces: Sequence[str]
) -> int:
    """The same sum over all the alerts of an incident, so it is never below any one of them."""
    best = {"identity": 0, "data": 0}
    for alert in reasons:
        for reason in alert:
            if reason.get("kind") in best:
                best[reason["kind"]] = max(best[reason["kind"]], int(reason["points"]))
    points = _SEVERITY_POINTS[severity] + sum(best.values())
    return min(100, points + sum(r.points for r in _surfaces(surfaces)))
