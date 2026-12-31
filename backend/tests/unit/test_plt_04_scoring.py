"""PLT-04-T03: precision and recall on results labelled by hand, and the guard's arithmetic."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from trustgrid.detect.engine import Alert
from trustgrid.scenarios import guard
from trustgrid.scenarios.guard import MARGIN, Baseline, problems, read_baseline, write_baseline
from trustgrid.scenarios.replay import Replay, ReplayedAlert
from trustgrid.scenarios.scoring import Judged, Score, score


def hit(rule: str, severity: str = "high") -> Judged:
    return Judged(rule, severity, True)


def wrong(rule: str, severity: str = "high") -> Judged:
    return Judged(rule, severity, False)


def test_plt_04_t03_precision_and_recall_match_a_count_by_hand() -> None:
    # Expected A, B, C, D. A saw the attack twice and was wrong once; B saw it; C only fired on
    # ordinary activity; D was silent; E saw it although nobody expected that.
    found = score(
        [hit("A"), hit("A"), wrong("A"), hit("B"), wrong("C"), hit("E")], ["A", "B", "C", "D"]
    )

    assert (found.true_positives, found.false_positives, found.false_negatives) == (4, 2, 2)
    assert found.precision == pytest.approx(4 / 6)
    assert found.recall == pytest.approx(2 / 4)
    assert found.missed == ("C", "D")  # a false alarm is not a find
    assert found.unexpected == ("E",)
    assert found.fired == ("A", "B", "C", "E")
    assert not found.passed(benign=False)


def test_plt_04_t03_nothing_fired_and_nothing_expected_have_no_ratio() -> None:
    silent = score([], ["A"])
    assert (silent.precision, silent.recall, silent.missed) == (None, 0.0, ("A",))
    quiet = score([], [], benign=True)
    assert (quiet.precision, quiet.recall, quiet.passed(benign=True)) == (None, None, True)


def test_plt_04_t03_a_perfect_result_and_a_rule_named_twice() -> None:
    found = score([hit("A"), hit("B")], ["B", "A", "A"])
    assert (found.precision, found.recall, found.expected) == (1.0, 1.0, ("A", "B"))
    assert found.passed(benign=False)


def test_plt_04_t03_on_a_benign_week_low_alerts_are_accepted_and_high_ones_are_false() -> None:
    low = score([wrong("A", "low"), wrong("B", "medium")], [], benign=True)
    assert (low.false_positives, low.accepted, low.precision) == (0, 2, None)
    assert low.passed(benign=True)
    for severity in ("high", "critical"):
        high = score([wrong("A", "low"), wrong("B", severity)], [], benign=True)
        assert (high.false_positives, high.accepted, high.precision) == (1, 1, 0.0)
        assert not high.passed(benign=True)


def test_plt_04_t03_a_low_false_alarm_counts_in_an_attack_scenario() -> None:
    assert score([hit("A"), wrong("B", "low")], ["A"]).precision == 0.5


def result(name: str, found: Score, *, benign: bool = False) -> Replay:
    return Replay(name, benign, 10, [], [], found)


def test_plt_04_t04_the_guard_allows_the_margin_and_not_more() -> None:
    before = Baseline({"SC-X": 0.75}, margin=0.25)
    half = score([hit("A"), hit("B")], ["A", "B", "C", "D"])
    quarter = score([hit("A")], ["A", "B", "C", "D"])
    assert problems([result("SC-X", half)], before) == []  # exactly the margin
    [said] = problems([result("SC-X", quarter)], before)
    assert "0.75 to 0.25" in said
    assert "B, C, D" in said


def test_plt_04_t04_a_benign_week_is_guarded_for_high_alerts_and_for_noise() -> None:
    before = Baseline({}, accepted={"SC-Y": 1})

    def said(*alerts: Judged) -> list[str]:
        return problems([result("SC-Y", score(alerts, [], benign=True), benign=True)], before)

    assert said(wrong("A", "low")) == []
    assert "1 high or critical" in said(wrong("A", "critical"))[0]
    assert "2 low or medium" in said(wrong("A", "low"), wrong("B", "medium"))[0]


def test_plt_04_t04_a_scenario_that_is_not_compared_is_a_problem() -> None:
    good = result("SC-NEW", score([hit("A")], ["A"]))
    said = problems([good], Baseline({"SC-GONE": 1.0}))
    assert len(said) == 2
    assert "SC-NEW: not in the baseline" in said[0]
    assert "SC-GONE: in the baseline but not replayed" in said[1]


def test_plt_04_t04_a_baseline_is_read_back_as_it_was_written(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    results = [
        result("SC-X", score([hit("A")], ["A", "B", "C"])),
        result("SC-Y", score([wrong("A", "low")], [], benign=True), benign=True),
    ]
    write_baseline(results, path)
    assert read_baseline(path) == Baseline({"SC-X": 0.3333}, MARGIN, {"SC-Y": 1}, {"SC-X": {}}, {})
    assert problems(results, read_baseline(path)) == []


# Rule by rule: the recall counts rows of the plan, and several rules can stand for one row ------
def fired(rule: str, severity: str = "high", *, true: bool = True) -> ReplayedAlert:
    at = datetime(2026, 12, 25, tzinfo=UTC)
    alert = Alert(rule, rule, severity, "T1", "ann", at, at, at, 1, ("e",), "m", {})
    return ReplayedAlert(alert, rule[:6], true, 0.0)


def replayed(name: str, *alerts: ReplayedAlert, benign: bool = False) -> Replay:
    judged = [Judged(a.detection, a.alert.severity, a.true) for a in alerts]
    found = score(judged, [] if benign else ["DR-003"], benign=benign)
    return Replay(name, benign, 10, list(alerts), [], found)


ACCEPTED = (fired("DR-003"), fired("DR-003B", "low"), fired("DR-009", true=False))


@pytest.fixture
def accepted(tmp_path: Path) -> Baseline:
    write_baseline([replayed("SC-X", *ACCEPTED)], tmp_path / "b.json")
    return read_baseline(tmp_path / "b.json")


@pytest.mark.parametrize(
    ("alerts", "said"),
    [
        (ACCEPTED, []),
        ((ACCEPTED[0], ACCEPTED[1]), []),  # a false alarm less
        ((*ACCEPTED, fired("DR-005")), []),  # another rule sees it too
        ((fired("DR-003", "critical"), *ACCEPTED), []),
        (ACCEPTED[1:], ["DR-003 no longer sees the attack"]),
        ((ACCEPTED[0], ACCEPTED[2]), ["DR-003B no longer sees the attack"]),
        ((fired("DR-003", true=False), *ACCEPTED[1:]),
         ["DR-003 no longer sees the attack", "DR-003 raises 1 false alarm(s), 0 accepted"]),
        ((fired("DR-003", "medium"), *ACCEPTED[1:]), ["DR-003 is only medium, was high"]),
        ((*ACCEPTED, ACCEPTED[2]), ["DR-009 raises 2 false alarm(s), 1 accepted"]),
        ((*ACCEPTED, fired("DR-020", true=False)), ["DR-020 raises 1 false alarm(s), 0 accepted"]),
    ],
)  # fmt: skip
def test_plt_04_t04_each_rule_is_guarded_and_not_only_its_row_in_the_plan(
    accepted: Baseline, alerts: tuple[ReplayedAlert, ...], said: list[str]
) -> None:
    assert problems([replayed("SC-X", *alerts)], accepted) == [f"SC-X: {line}" for line in said]


def test_plt_04_t04_a_rule_without_a_scenario_is_on_the_open_list_or_is_a_problem(
    accepted: Baseline, monkeypatch: pytest.MonkeyPatch
) -> None:
    results = [replayed("SC-X", *ACCEPTED)]
    monkeypatch.setattr(guard, "WITHOUT_SCENARIO", {"DR-050": "why"})

    def said(*rules: str, seen: list[Replay] = results) -> list[str]:
        return problems(seen, accepted, ["DR-003", "DR-003B", *rules])

    assert said("DR-050") == []
    assert said("DR-050", "DR-051") == [
        "DR-051: sees the attack in no accepted scenario, so nothing guards it"
    ]
    assert said() == ["DR-050: on the list of rules without a scenario, but it is gone"]
    now_seen = [replayed("SC-X", *ACCEPTED, fired("DR-050"))]
    assert said("DR-050", seen=now_seen) == [
        "DR-050: on the list of rules without a scenario, but SC-X has it"
    ]


# N9 of the review: one noisy rule must not hide behind the allowance of another ------------------
def test_plt_04_t04_the_normal_week_is_compared_rule_by_rule(tmp_path: Path) -> None:
    def week(*alerts: ReplayedAlert) -> list[Replay]:
        return [replayed("SC-Y", *alerts, benign=True)]

    usual = fired("DR-003B", "low", true=False)
    write_baseline(week(usual), tmp_path / "b.json")
    before = read_baseline(tmp_path / "b.json")

    assert problems(week(usual), before) == []
    assert problems(week(), before) == []
    assert problems(week(fired("DR-007", "medium", true=False)), before) == [
        "SC-Y: DR-007 raises 1 medium alert(s) on ordinary activity, 0 accepted"
    ]
    assert problems(week(fired("DR-003B", "medium", true=False)), before) == [
        "SC-Y: DR-003B raises 1 medium alert(s) on ordinary activity, 0 accepted"
    ]


def test_plt_04_t04_the_committed_baseline_names_the_rules_of_the_normal_week() -> None:
    before = read_baseline()

    for name, count in before.accepted.items():
        assert sum(n for found in before.week[name].values() for n in found.values()) == count
