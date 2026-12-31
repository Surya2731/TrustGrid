"""TEL-08, TEL-10-T03: time to exfiltration, labels and DR-029 over plain findings."""

from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from itertools import permutations

import pytest

from trustgrid.detect.engine import Alert, DetectEvent
from trustgrid.incidents.exfil import COMPOSITE, Speed, find_chain, labels_of, speed_of
from trustgrid.incidents.replayed import replayed_incidents

DAY = datetime(2026, 12, 25, tzinfo=UTC)


def at(hour: int, minute: int = 0, second: int = 0) -> datetime:
    return DAY + timedelta(hours=hour, minutes=minute, seconds=second)


@dataclass(frozen=True)
class F:
    first_seen: datetime
    fired_at: datetime
    surfaces: tuple[str, ...] = ("identity",)
    tactic: str | None = "initial_access"
    technique: str = "T1078 Valid Accounts"
    status: str = "open"
    rule_id: str = "DR-001"
    onset_at: datetime | None = None


LOGIN = F(at(10), at(10, 5))
HOST = F(at(10, 10), at(10, 12), ("endpoint",), "execution", "T1204 User Execution")
THEFT = F(
    at(10, 50), at(10, 58), ("saas",), "exfiltration", "T1567 Exfiltration", rule_id="DR-013B"
)
NOTE = F(at(11), at(11), ("endpoint",), "impact", "T1657 Financial Theft", rule_id="DR-014B")
NO_BACKUP = F(at(11), at(11), ("cloud",), "impact", "T1490 Inhibit System Recovery")
ENCRYPTED = F(at(11), at(11), ("endpoint",), "impact", "T1486 Data Encrypted for Impact")


def test_tel_08_t01_exfiltration_time_is_computed() -> None:
    speed = speed_of([THEFT, LOGIN])
    assert (speed.compromised_at, speed.exfiltrated_at) == (at(10), at(10, 58))
    assert speed.minutes == 58


def test_tel_08_t02_no_exfiltration_gives_none_and_not_zero() -> None:
    speed = speed_of([LOGIN, HOST, NOTE])
    assert speed.exfiltrated_at is None
    assert speed.minutes is None
    assert speed.faster_than_benchmark is False
    assert speed_of([]).minutes is None


def test_tel_08_how_long_a_theft_took_is_unknown_when_nothing_was_seen_before_it() -> None:
    alone = replace(THEFT, onset_at=THEFT.fired_at)
    assert speed_of([alone]).exfiltrated_at == at(10, 58)
    assert speed_of([alone]).minutes is None
    assert labels_of([alone, NOTE]) == ["data_extortion"]


@pytest.mark.parametrize(
    ("taken", "faster"),
    [
        (timedelta(minutes=40), True),
        (timedelta(minutes=71, seconds=59), True),
        (timedelta(minutes=72), False),
        (timedelta(minutes=73), False),
        (timedelta(seconds=1), True),
        (timedelta(0), False),  # nobody measured it
    ],
)
def test_tel_08_t03_the_benchmark(taken: timedelta, faster: bool) -> None:
    assert Speed(at(10), at(10) + taken).faster_than_benchmark is faster


def test_tel_08_a_dismissed_alert_counts_for_nothing() -> None:
    early = replace(LOGIN, first_seen=at(3), status="dismissed")
    assert speed_of([early, LOGIN, THEFT]).minutes == 58
    assert speed_of([LOGIN, replace(THEFT, status="dismissed")]).minutes is None


@pytest.mark.parametrize(
    ("alerts", "labels"),
    [
        ([LOGIN, HOST], []),
        ([LOGIN, THEFT], ["fast_exfiltration"]),
        ([LOGIN, NOTE], []),  # a note alone: nothing shows that data left
        ([LOGIN, THEFT, NOTE], ["data_extortion", "fast_exfiltration"]),
        ([replace(LOGIN, first_seen=at(1)), THEFT, NOTE], ["data_extortion"]),
        ([LOGIN, NO_BACKUP], []),
        ([NO_BACKUP, NOTE], ["ransomware"]),
        ([ENCRYPTED], ["ransomware"]),
        ([replace(LOGIN, first_seen=at(1)), THEFT, NOTE, NO_BACKUP], ["ransomware"]),
        ([THEFT, NOTE, ENCRYPTED], ["ransomware", "fast_exfiltration"]),
        ([LOGIN, THEFT, replace(NOTE, status="dismissed")], ["fast_exfiltration"]),
    ],
)
def test_tel_10_t03_labels(alerts: list[F], labels: list[str]) -> None:
    assert labels_of(alerts) == labels


def test_dr_029_whatever_the_order() -> None:
    chains = {find_chain(order) for order in permutations([LOGIN, HOST, THEFT, NOTE])}
    [chain] = chains
    assert chain is not None
    assert (chain.first_seen, chain.fired_at, chain.minutes) == (at(10), at(10, 58), 58)
    assert chain.surfaces == ("identity", "endpoint", "saas")


@pytest.mark.parametrize(
    "alerts",
    [
        [LOGIN, THEFT],  # no endpoint
        [HOST, THEFT],  # no identity
        [LOGIN, HOST, NOTE],  # nothing left
        [LOGIN, HOST, replace(THEFT, surfaces=("network",))],  # neither cloud nor SaaS
        [replace(LOGIN, first_seen=at(9, 45, 59)), HOST, THEFT],  # 72 minutes and a second
        [LOGIN, replace(HOST, status="dismissed"), THEFT],
        [],
    ],
)
def test_dr_029_needs_all_of_it(alerts: list[F]) -> None:
    assert find_chain(alerts) is None


def test_dr_029_at_72_minutes_and_not_by_itself() -> None:
    whole = [replace(LOGIN, first_seen=at(9, 46)), HOST, THEFT]
    assert find_chain(whole) is not None
    own = F(at(1), at(1), ("identity", "endpoint", "saas"), "exfiltration", rule_id=COMPOSITE.id)
    assert find_chain([own]) is None
    assert find_chain([*whole, own]) == find_chain(whole)


def test_dr_029_fires_when_the_last_part_was_seen() -> None:
    late = replace(HOST, first_seen=at(12), fired_at=at(12, 1))
    chain = find_chain([LOGIN, late, THEFT])
    assert chain is not None
    assert (chain.fired_at, chain.minutes) == (at(12, 1), 58)


def _event(n: int, when: datetime, who: str, surface: str) -> DetectEvent:
    return DetectEvent(
        id=str(n), ts=when, source_type="idp", source_id="s", surface=surface, actor_id=who,
        actor_name=who, actor_type="human", action="login", outcome="success", target_type=None,
        target_id=None, src_ip=None, device_id=None, session_id=None, country=None,
    )  # fmt: skip


def _alert(event: DetectEvent, tactic: str) -> Alert:
    return Alert(
        rule_id=f"R-{event.id}", rule_name="r", severity="high", technique="T1078", entity="x",
        fired_at=event.ts, first_seen=event.ts, last_seen=event.ts, count=1,
        event_ids=(event.id,), message="m", evidence={}, tactic=tactic, all_event_ids=(event.id,),
    )  # fmt: skip


def test_dr_029_in_a_replay_only_joins_what_correlation_joins() -> None:
    def run(third: str) -> list[bool]:
        events = [
            _event(1, at(10), "ann", "identity"),
            _event(2, at(10, 10), "ann", "endpoint"),
            _event(3, at(10, 58), third, "saas"),
        ]
        alerts = [_alert(e, t) for e, t in zip(events, ("", "", "exfiltration"), strict=True)]
        found = replayed_incidents(alerts, events, timedelta(hours=2))
        chains = [i.chain for i in found if i.chain]
        assert all(c.rule_id == "DR-029" and c.count == 3 for c in chains)
        return [i.chain is not None for i in found]

    assert run("ann") == [True]
    assert run("bob") == [False, False]


def test_tel_08_what_was_still_normal_is_not_the_compromise() -> None:
    """A stolen session: the alert begins with the owner's own sign-in, hours before."""
    session = replace(LOGIN, first_seen=at(6), onset_at=at(10, 10), fired_at=at(10, 10))
    assert speed_of([session, THEFT]).compromised_at == at(10, 10)
    assert speed_of([session, THEFT]).minutes == 48
    assert speed_of([session, HOST, THEFT]).minutes == 48
    assert speed_of([session, replace(HOST, first_seen=at(10, 5)), THEFT]).minutes == 53
