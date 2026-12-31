"""Attack surfaces: which are seen, and which nobody could see (TEL-07). Pure code."""

from collections import defaultdict
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from trustgrid.schemas.event import SourceType, Surface

LABELS = {
    Surface.IDENTITY: "Identity",
    Surface.ENDPOINT: "Endpoint",
    Surface.NETWORK: "Network",
    Surface.CLOUD: "Cloud",
    Surface.SAAS: "SaaS apps",
    Surface.EMAIL: "Email",
    Surface.BROWSER: "Browser",
    Surface.HYPERVISOR: "Hypervisor",
    Surface.AI: "AI platforms",
    Surface.BUILD: "Build and packages",
    Surface.HUMAN: "People (HR and help desk)",
}
# Where the logs of each kind belong, as ingest/normalize.py files them. No kind of log TRUSTGRID
# reads tells of email or browsers by itself, so these two are blind spots until one does.
OF_SOURCE = {
    SourceType.IDP: Surface.IDENTITY,
    SourceType.CLOUD_AUDIT: Surface.CLOUD,
    SourceType.SAAS_AUDIT: Surface.SAAS,
    SourceType.ENDPOINT: Surface.ENDPOINT,
    SourceType.PROXY: Surface.NETWORK,
    SourceType.HYPERVISOR: Surface.HYPERVISOR,
    SourceType.AI_PLATFORM: Surface.AI,
    SourceType.BUILD: Surface.BUILD,
    SourceType.HR: Surface.HUMAN,
    SourceType.HELPDESK: Surface.HUMAN,
}


class Log(Protocol):
    @property
    def surface(self) -> str: ...
    @property
    def source_id(self) -> str: ...
    @property
    def events(self) -> int: ...
    @property
    def last_at(self) -> datetime: ...


class ReadsLogs(Protocol):
    @property
    def sources(self) -> Sequence[SourceType]: ...


@dataclass(frozen=True)
class InIncident:
    surface: str
    label: str
    seen: bool
    logs: bool


def of_incident(seen: Collection[str], logs: Collection[str]) -> list[InIncident]:
    """Every surface. What was seen had logs, also when they have been deleted since."""
    return [
        InIncident(s.value, label, s.value in seen, s.value in seen or s.value in logs)
        for s, label in LABELS.items()
    ]


@dataclass(frozen=True)
class Covered:
    surface: str
    label: str
    covered: bool
    events_30d: int
    last_event_at: datetime | None
    sources: list[str]
    rules: int
    incidents_30d: int


@dataclass(frozen=True)
class Report:
    surfaces: list[Covered]

    @property
    def covered(self) -> int:
        return sum(1 for s in self.surfaces if s.covered)

    @property
    def score(self) -> int:
        """Every surface weighs the same: which one an attacker takes is not ours to guess."""
        return round(100 * self.covered / len(self.surfaces))

    @property
    def blind_spots(self) -> list[str]:
        return [s.surface for s in self.surfaces if not s.covered]


def report(
    logs: Iterable[Log], rules: Iterable[ReadsLogs], incidents: Iterable[Collection[str]]
) -> Report:
    """`rules` are those that are on."""
    of: dict[str, list[Log]] = defaultdict(list)
    for log in logs:
        of[log.surface].append(log)
    read = [{OF_SOURCE[s].value for s in rule.sources if s in OF_SOURCE} for rule in rules]
    touched = [set(surfaces) for surfaces in incidents]
    return Report(
        [
            Covered(
                surface=s.value,
                label=label,
                covered=bool(of[s.value]),
                events_30d=sum(log.events for log in of[s.value]),
                last_event_at=max((log.last_at for log in of[s.value]), default=None),
                sources=sorted({log.source_id for log in of[s.value]}),
                rules=sum(1 for surfaces in read if s.value in surfaces),
                incidents_30d=sum(1 for surfaces in touched if s.value in surfaces),
            )
            for s, label in LABELS.items()
        ]
    )
