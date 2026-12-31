"""How fast data left, what kind of attack it looks like, and DR-029 (TEL-08, TEL-10). Pure code.

All of it is worked out from the alerts an incident has now, every time they change, and nothing
is added to what was there. So logs that come late correct it, in whatever order they come.
Alerts a person dismissed say nothing, and DR-029, which rests on these facts, is not one of them.

DR-029 is about an incident and not about events, so it cannot be a rule file. `COMPOSITE` says
what the list of rules shows for it.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

BENCHMARK = timedelta(minutes=72)  # the fastest quarter of attacks, in the threat report
EXFILTRATION = "exfiltration"
_IDS = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_NOTE, _ENCRYPTED, _NO_RECOVERY = "T1657", "T1486", "T1490"


@dataclass(frozen=True)
class CompositeRule:
    id: str
    name: str
    description: str
    severity: str
    technique: str
    version: str


COMPOSITE = CompositeRule(
    id="DR-029",
    name="Multi-surface chain inside 72 minutes",
    description="An incident has activity on identity, on an endpoint and in the cloud or a SaaS "
    "app, and data left within 72 minutes of its first event. It looks at whole incidents, so it "
    "sees only what other rules raised, and only what correlation joined.",
    severity="critical",
    technique="Composite",
    version="1",
)


class Finding(Protocol):
    """What this reads of an alert."""

    @property
    def rule_id(self) -> str: ...
    @property
    def technique(self) -> str: ...
    @property
    def tactic(self) -> str | None: ...
    @property
    def status(self) -> str: ...
    @property
    def surfaces(self) -> Sequence[str]: ...
    @property
    def first_seen(self) -> datetime: ...
    @property
    def onset_at(self) -> datetime | None: ...
    @property
    def fired_at(self) -> datetime: ...


def techniques_in(text: str) -> list[str]:
    """`T1560 Archive Collected Data / T1567 ...` names two."""
    return list(dict.fromkeys(_IDS.findall(text)))


def standing[F: Finding](alerts: Sequence[F]) -> list[F]:
    return [a for a in alerts if a.status != "dismissed" and a.rule_id != COMPOSITE.id]


@dataclass(frozen=True)
class Speed:
    compromised_at: datetime | None
    exfiltrated_at: datetime | None

    @property
    def taken(self) -> timedelta | None:
        """None when no theft was seen, which is not the same as no time at all. None as well when
        the theft is the first thing that was seen: how long they were in before, nobody knows."""
        if self.compromised_at is None or self.exfiltrated_at is None:
            return None
        if self.exfiltrated_at <= self.compromised_at:
            return None
        return self.exfiltrated_at - self.compromised_at

    @property
    def minutes(self) -> float | None:
        return None if self.taken is None else round(self.taken.total_seconds() / 60, 1)

    @property
    def faster_than_benchmark(self) -> bool:
        return self.taken is not None and self.taken < BENCHMARK


def speed_of(alerts: Sequence[Finding]) -> Speed:
    """An alert can begin with what was still normal, such as the owner's own sign-in before a
    stolen session was used. Its onset is the first moment that was not."""
    counted = standing(alerts)
    return Speed(
        min((a.onset_at or a.first_seen for a in counted), default=None),
        min((a.fired_at for a in counted if a.tactic == EXFILTRATION), default=None),
    )


def labels_of(alerts: Sequence[Finding]) -> list[str]:
    """Told apart by the techniques the rules name, so a rule of your own counts as well. A note and
    no way to recover is ransomware also when nobody saw files being encrypted."""
    counted = standing(alerts)
    named = {t.split(".")[0] for a in counted for t in techniques_in(a.technique)}
    ransomware = _ENCRYPTED in named or {_NOTE, _NO_RECOVERY} <= named
    speed = speed_of(alerts)
    found = []
    if ransomware:
        found.append("ransomware")
    elif speed.exfiltrated_at is not None and _NOTE in named:
        found.append("data_extortion")
    if speed.faster_than_benchmark:
        found.append("fast_exfiltration")
    return found


@dataclass(frozen=True)
class Chain:
    """What DR-029 found in one incident."""

    first_seen: datetime  # the first compromise
    fired_at: datetime  # when the last of what it needs had been seen
    exfiltrated_at: datetime
    surfaces: tuple[str, ...]

    @property
    def minutes(self) -> int:
        return int((self.exfiltrated_at - self.first_seen).total_seconds() // 60)


def find_chain(alerts: Sequence[Finding]) -> Chain | None:
    """DR-029 over the alerts of one incident."""
    speed = speed_of(alerts)
    start, end = speed.compromised_at, speed.exfiltrated_at
    if start is None or end is None or end - start > BENCHMARK:
        return None
    since: dict[str, datetime] = {}
    for alert in standing(alerts):
        for surface in alert.surfaces:
            since[surface] = min(alert.fired_at, since.get(surface, alert.fired_at))
    outside = [s for s in ("cloud", "saas") if s in since]
    if "identity" not in since or "endpoint" not in since or not outside:
        return None
    complete = max(since["identity"], since["endpoint"], min(since[s] for s in outside))
    return Chain(
        first_seen=start,
        fired_at=max(complete, end),
        exfiltrated_at=end,
        surfaces=("identity", "endpoint", *outside),
    )
