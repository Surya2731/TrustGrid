"""TEL-07: the surfaces of an incident, and the ones nobody watches."""

from dataclasses import dataclass
from datetime import UTC, datetime

from trustgrid.incidents.surfaces import LABELS, OF_SOURCE, of_incident, report
from trustgrid.ingest.normalize import _SURFACE
from trustgrid.schemas.event import SourceType, Surface

NOW = datetime(2026, 12, 25, tzinfo=UTC)


@dataclass(frozen=True)
class Log:
    surface: str
    source_id: str = "s"
    events: int = 5
    last_at: datetime = NOW


@dataclass(frozen=True)
class Reads:
    sources: tuple[SourceType, ...]


def test_tel_07_t01_surfaces_of_an_incident_are_counted() -> None:
    found = of_incident(["cloud", "endpoint", "identity"], ["identity", "network"])
    assert sum(1 for s in found if s.seen) == 3
    assert len(found) == 11
    by_id = {s.surface: s for s in found}
    assert (by_id["network"].seen, by_id["network"].logs) == (False, True)
    assert (by_id["saas"].seen, by_id["saas"].logs) == (False, False)
    assert by_id["cloud"].logs  # seen, so there were logs


def test_tel_07_t02_no_cloud_logs_is_a_blind_spot() -> None:
    rules = [Reads((SourceType.CLOUD_AUDIT, SourceType.IDP)), Reads((SourceType.IDP,))]
    found = report([Log("identity", "a", 2), Log("identity", "b", 3)], rules, [["identity"], []])
    assert "cloud" in found.blind_spots
    assert "identity" not in found.blind_spots
    assert (found.covered, len(found.surfaces), found.score) == (1, 11, 9)
    identity, cloud = (
        next(s for s in found.surfaces if s.surface == n) for n in ("identity", "cloud")
    )
    assert (identity.events_30d, identity.sources, identity.rules) == (5, ["a", "b"], 2)
    assert (identity.incidents_30d, identity.last_event_at) == (1, NOW)
    assert (cloud.covered, cloud.rules, cloud.last_event_at) == (False, 1, None)


def test_tel_07_nothing_and_everything() -> None:
    assert report([], [], []).score == 0
    assert report([Log(s.value) for s in Surface], [], []).score == 100


def test_tel_07_every_surface_and_every_kind_of_log_is_known() -> None:
    assert set(LABELS) == set(Surface)
    assert OF_SOURCE == _SURFACE
