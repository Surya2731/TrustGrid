"""PLT-04: the scripted scenarios replayed through the rules as they ship."""

import dataclasses
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from helpers import make_app
from trustgrid.datagen.demo import build_demo, load_demo
from trustgrid.datagen.generator import run_script
from trustgrid.datagen.scenarios import CATALOG, REGISTRY
from trustgrid.db.models import EventRecord
from trustgrid.db.session import session_scope
from trustgrid.detect.rule import Severity
from trustgrid.incidents.exfil import COMPOSITE
from trustgrid.scenarios.__main__ import main, shipped_rules
from trustgrid.scenarios.guard import BASELINE, WITHOUT_SCENARIO, problems, read_baseline
from trustgrid.scenarios.replay import Case, Replay, Rules, describe_all, replay, replay_all
from trustgrid.scenarios.scoring import Judged, score

ATTACKS = [name for name, card in CATALOG.items() if not card.benign]


@pytest.fixture(scope="module")
def rules() -> Rules:
    return shipped_rules()


@pytest.fixture(scope="module")
def results(rules: Rules) -> dict[str, Replay]:
    return {r.scenario_id: r for r in replay_all(rules)}


def test_plt_04_t01_replaying_sc01_fires_the_expected_rules_at_the_expected_times(
    results: dict[str, Replay],
) -> None:
    done, expected = results["SC-01"], run_script("SC-01").expected
    assert done.score.missed == ()
    first = {
        rule: min(a.minutes for a in done.alerts if a.true and a.detection == rule)
        for rule in expected["rules"]
    }
    for rule, (earliest, latest) in expected["timing"].items():
        assert earliest <= first[rule] <= latest, (rule, first[rule])


def test_plt_04_t02_a_normal_week_raises_no_high_alert(results: dict[str, Replay]) -> None:
    loud = [a.alert for a in results["SC-12"].alerts if a.alert.severity in ("high", "critical")]
    assert [(a.rule_id, a.entity, a.message) for a in loud] == []
    assert results["SC-12"].passed


def test_plt_04_t02_the_normal_week_holds_what_a_rule_could_be_wrong_about() -> None:
    script = run_script("SC-12")
    actions = {e.action for e in script.benign_events}
    assert not script.attack_events
    assert {
        "delete_snapshot", "delete_db_snapshot", "delete_recovery_point", "attach_role_policy",
        "user_lifecycle_create", "user_account_privilege_grant", "host_config_changed",
        "mfa_reset", "software_installed", "ai_prompt", "bulk_export", "package_install_script",
        "person_registered", "app_oauth2_as_consent_grant",
    } <= actions  # fmt: skip
    encrypted = [e for e in script.benign_events if e.target and e.target.id.endswith(".gpg")]
    assert len(encrypted) >= 20  # one program that writes many encrypted files in minutes
    assert max(e.ts for e in encrypted) - min(e.ts for e in encrypted) < timedelta(minutes=5)
    assert {e.geo.country for e in script.benign_events if e.geo} >= {"GB", "JP"}  # travel


def attack_case(done: Replay) -> Case:
    [case] = [c for c in done.incidents if c.attack]
    return case


@pytest.mark.parametrize("name", [n for n in ATTACKS if n != "SC-06"])
def test_plt_04_each_attack_becomes_one_incident(results: dict[str, Replay], name: str) -> None:
    case, expected = attack_case(results[name]), run_script(name).expected["incident"]
    assert case.severity in ("high", "critical")
    if "severity" in expected:
        assert case.severity == expected["severity"]


def test_plt_04_the_fake_worker_is_seen_in_two_places_that_nothing_ties_together(
    results: dict[str, Replay],
) -> None:
    """The registration knows a reference and the laptop knows a login. No log says they are one
    person, so a reviewer has to see that."""
    assert [c.surfaces for c in results["SC-06"].incidents] == [("human",), ("endpoint",)]


@pytest.mark.parametrize(
    ("name", "label", "unseen"),
    [
        ("SC-01", None, 0),
        ("SC-04", "ransomware", 0),
        # The time runs from the first thing a rule noticed. Here that is not the sign-in the story
        # starts with, so the time comes out shorter, by this many minutes.
        ("SC-09", "fast_exfiltration", 7),
        # The theft itself is the first thing noticed: how long they were in before, nobody knows.
        ("SC-11", "data_extortion", None),
    ],
)
def test_plt_04_the_label_and_the_time_to_exfiltration_are_the_story_s(
    results: dict[str, Replay], name: str, label: str | None, unseen: int | None
) -> None:
    case = attack_case(results[name])
    told = run_script(name).expected["incident"]["minutes_to_exfiltration"]
    assert case.minutes_to_exfiltration == (None if unseen is None else told - unseen)
    kinds = {"ransomware", "data_extortion"}
    assert kinds & set(case.labels) == kinds & {label}
    assert label is None or label in case.labels
    # SC-04 took longer than the 72 minutes of the report. DR-029 also wants the chain to cross
    # identity, endpoint and cloud or SaaS, which only SC-09 does in that time.
    assert ("fast_exfiltration" in case.labels) is (name in ("SC-01", "SC-09"))
    assert ("DR-029" in case.rules) is (name == "SC-09")


def test_plt_04_t04_nothing_was_lost_since_the_committed_baseline(
    results: dict[str, Replay], rules: Rules
) -> None:
    assert problems(results.values(), read_baseline(), [r.id for r, _ in rules]) == []


# What the review took away without the guard saying a word.
GONE = ("DR-003", "DR-005", "DR-007B", "DR-010B", "DR-013", "DR-014B", "DR-026", "DR-027",
        "DR-027B", "DR-027D")  # fmt: skip


def without(result: Replay, rule: str) -> Replay:
    alerts = [a for a in result.alerts if a.alert.rule_id != rule]
    judged = [Judged(a.detection, a.alert.severity, a.true) for a in alerts]
    return dataclasses.replace(
        result,
        alerts=alerts,
        score=score(judged, result.score.expected, benign=result.benign),
    )


def test_plt_04_t04_no_rule_can_fall_silent_without_the_guard_saying_so(
    results: dict[str, Replay], rules: Rules
) -> None:
    baseline = read_baseline()
    for rule, _ in rules:
        left = [without(r, rule.id) for r in results.values()]
        silent = problems(left, baseline, [r.id for r, _ in rules])
        removed = problems(left, baseline, [r.id for r, _ in rules if r.id != rule.id])
        assert silent or rule.id in WITHOUT_SCENARIO, rule.id
        assert any(rule.id in line for line in removed), rule.id


def test_plt_04_t04_ten_rules_taken_away_are_ten_rules_missed(rules: Rules) -> None:
    left = [(rule, version) for rule, version in rules if rule.id not in GONE]
    said = "\n".join(problems(replay_all(left), read_baseline(), [rule.id for rule, _ in left]))
    assert [
        name for name in GONE if f"{name} no longer" not in said and f"{name}:" not in said
    ] == []


def test_plt_04_t04_rules_turned_down_to_low_fail_the_guard(
    results: dict[str, Replay], rules: Rules
) -> None:
    low = [(rule.model_copy(update={"severity": Severity.LOW}), version) for rule, version in rules]
    said = problems(replay_all(low), read_baseline(), [rule.id for rule, _ in low])
    for name in ATTACKS:
        for a in results[name].alerts:
            if a.true and a.alert.severity != "low" and a.alert.rule_id != COMPOSITE.id:
                line = f"{name}: {a.alert.rule_id} is only low, was {a.alert.severity}"
                assert line in said


def test_plt_04_t04_the_baseline_guards_every_scenario() -> None:
    baseline = read_baseline()
    assert set(baseline.recall) == set(ATTACKS)
    assert set(baseline.rules) == set(ATTACKS)
    assert set(baseline.accepted) == set(REGISTRY) - set(ATTACKS)
    assert baseline.false_alarms == {"SC-05": {"DR-023": 1}}  # `sharp`: one letter from `sharpe`
    # One lost rule must always be more than the margin, in the scenario with the most of them.
    assert baseline.margin < min(1 / len(d.expected) for d in describe_all() if d.expected)


def test_plt_04_t04_the_command_fails_when_a_rule_is_lost(
    rules: Rules, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    before = BASELINE.read_text()
    assert main([], rules=[r for r in rules if r[0].detection_id != "DR-024"]) == 1
    assert "FAILED SC-05: recall fell from 1.00 to 0.50, missing DR-024" in capsys.readouterr().out
    assert BASELINE.read_text() == before

    accepted = tmp_path / "baseline.json"
    assert main(["--accept"], rules=rules, path=accepted) == 0
    out = capsys.readouterr().out
    assert "FAILED" not in out
    assert all(name in out for name in REGISTRY)
    assert json.loads(accepted.read_text())["accepted_alerts"].keys() == {"SC-12"}


def test_plt_04_a_replay_is_the_same_every_time_and_not_tied_to_one_background(
    rules: Rules, results: dict[str, Replay]
) -> None:
    assert replay("SC-02", rules) == results["SC-02"]
    for name in ("SC-02", "SC-07", "SC-12"):
        other = replay(name, rules, seed=7)  # other people do other things around it
        assert other.score.recall == results[name].score.recall
        assert other.passed


def test_plt_04_the_score_counts_dr_029_which_no_rule_file_can_hold(
    results: dict[str, Replay],
) -> None:
    [chain] = [a for a in results["SC-09"].alerts if a.detection == "DR-029"]
    assert chain.true
    assert chain.alert.severity == "critical"
    others = [n for n in REGISTRY if n != "SC-09"
              and any(a.detection == "DR-029" for a in results[n].alerts)]  # fmt: skip
    assert others == []


def test_plt_04_an_unknown_scenario_is_refused(rules: Rules) -> None:
    with pytest.raises(KeyError):
        replay("SC-99", rules)


@pytest.mark.parametrize("name", list(REGISTRY))
def test_plt_04_a_script_says_what_it_is_and_never_tells_a_rule(name: str) -> None:
    script = run_script(name)
    events = [*script.attack_events, *script.benign_events]
    assert events
    assert bool(script.attack_events) is not CATALOG[name].benign
    assert len({e.id for e in events}) == len(events)
    assert all(e.synthetic for e in events)
    span = max(e.ts for e in events) - min(e.ts for e in events)
    assert span <= timedelta(days=7)
    for event in script.attack_events:  # the label is beside the events, never in one
        assert "attack" not in {k.lower() for k in event.attributes}
        assert name not in event.model_dump_json()


def test_plt_04_no_two_scenarios_share_a_person_a_device_or_an_attacker() -> None:
    """Several can be played into one organization, and must stay separate stories there."""
    seen: dict[str, str] = {}
    for name in REGISTRY:
        script = run_script(name)
        used = {i.external_id for i in script.identities}
        for event in (*script.attack_events, *script.benign_events):
            used |= {v.lower() for v in (event.src_ip, event.device_id) if v}
        for value in used:
            assert seen.setdefault(value, name) == name, value


def test_plt_04_no_scenario_shares_an_address_with_the_demo_it_is_played_into() -> None:
    now = datetime(2026, 12, 25, 12, tzinfo=UTC)
    app = make_app()
    with session_scope(app.state.session_factory) as session:
        load_demo(session, build_demo(42, now, profile="small", scenario=None))
        demo = set(session.scalars(select(EventRecord.src_ip).distinct()))
    for name in REGISTRY:
        assert not {e.src_ip for e in run_script(name).attack_events if e.src_ip} & demo, name
