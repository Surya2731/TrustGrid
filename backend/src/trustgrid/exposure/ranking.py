"""Which device to deal with first (RSP-07). Pure code.

Known to be attacked and reachable from the internet comes first. The points:

    known to be used in attacks       +40, and +2 for each further one, at most +6
    reachable from the internet       +35, and +6 for a hypervisor or a management system
    no log source linked               +6, or +4 when its logs have stopped
    nobody responsible                 +4
    a compensating control      -8 to -20 each

A control limits an attack, not the lack of an owner or of logs, so all of them together take off
no more than the first two lines gave. That keeps every score between 0 and 97 without cutting
anything, and the reasons always add up to the score.

At the same score: more known-exploited ids first, then fewer controls, then the name. So adding a
control never moves a device up, and adding a known-exploited id never moves it down.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass

# Strongest first: when they take off all there is, the weaker ones have nothing left to do.
CONTROLS = {
    "virtual_patch": (20, "A virtual patch blocks known attacks"),
    "ip_allowlist": (15, "Only listed addresses can reach it"),
    "waf": (12, "A web application firewall is in front of it"),
    "segmentation": (10, "It is on a separate network"),
    "ips": (8, "Intrusion prevention watches its traffic"),
    "mfa": (8, "Signing in to it takes MFA"),
}
_HAS_EVERYTHING_BEHIND_IT = ("hypervisor", "management")
_KNOWN, _ANOTHER, _MOST_OTHERS, _EXPOSED, _NEVER_PUBLIC = 40, 2, 3, 35, 6
_NO_LOGS, _LOGS_STOPPED, _NO_OWNER = 6, 4, 4


@dataclass(frozen=True)
class Exposed:
    """What the ranking looks at. `key` only identifies the device."""

    key: str
    name: str
    kind: str
    internet_facing: bool
    known_exploited: tuple[str, ...] = ()
    controls: tuple[str, ...] = ()
    owned: bool = True
    logs: str = "arriving"  # or none, stopped


@dataclass(frozen=True)
class Reason:
    text: str
    points: int


@dataclass(frozen=True)
class Ranked[T]:
    rank: int
    score: int
    reasons: list[Reason]
    asset: T


def _ids(asset: Exposed) -> list[str]:
    """Each id once, however it is written."""
    return list(dict.fromkeys(i.strip().upper() for i in asset.known_exploited if i.strip()))


def _controls(asset: Exposed) -> list[str]:
    held = {c.strip().lower() for c in asset.controls}
    return [name for name in CONTROLS if name in held]


def explain(asset: Exposed) -> list[Reason]:
    """Every point of the score, in the order it is counted."""
    found = []
    if ids := _ids(asset):
        others = min(len(ids) - 1, _MOST_OTHERS)
        shown = ", ".join(ids[:3]) + (f" and {len(ids) - 3} more" if len(ids) > 3 else "")
        verb = "is" if len(ids) == 1 else "are"
        found.append(Reason(f"{shown} {verb} used in attacks", _KNOWN + _ANOTHER * others))
    if asset.internet_facing:
        found.append(Reason("It can be reached from the internet", _EXPOSED))
        if asset.kind in _HAS_EVERYTHING_BEHIND_IT:
            text = "Whoever gets in here has everything behind it: it should never be public"
            found.append(Reason(text, _NEVER_PUBLIC))
    else:
        found.append(Reason("It cannot be reached from the internet", 0))
    left = sum(r.points for r in found)
    for name in _controls(asset):
        worth, text = CONTROLS[name]
        off = min(worth, left)
        left -= off
        found.append(Reason(text if off else f"{text}, but there is nothing left to lower", -off))
    if asset.logs == "none":
        found.append(Reason("No log source is linked, so an attack would not be seen", _NO_LOGS))
    elif asset.logs == "stopped":
        found.append(Reason("Its logs have stopped arriving", _LOGS_STOPPED))
    if not asset.owned:
        found.append(Reason("Nobody is on record as responsible for it", _NO_OWNER))
    return found


def rank[T](assets: Iterable[T], view: Callable[[T], Exposed]) -> list[Ranked[T]]:
    """All of them, the most urgent first. The order they came in makes no difference."""
    judged = []
    for item in assets:
        asset = view(item)
        reasons = explain(asset)
        order = (
            -sum(r.points for r in reasons),
            -len(_ids(asset)),
            sum(CONTROLS[c][0] for c in _controls(asset)),
            asset.name.casefold(),
            asset.key,
        )
        judged.append((order, reasons, item))
    judged.sort(key=lambda j: j[0])
    return [
        Ranked(n, -order[0], reasons, item) for n, (order, reasons, item) in enumerate(judged, 1)
    ]
