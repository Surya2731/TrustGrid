"""TEL-06: ATT&CK techniques and the rules that cover them."""

import pytest

from trustgrid.detect.loader import load_rule_text
from trustgrid.detect.rule import AnyRule
from trustgrid.detect.store import RuleStore
from trustgrid.incidents.attack import KNOWN, TACTICS, TOP, Matrix, RuleState, matrix, needs
from trustgrid.incidents.auto import builtin_rules
from trustgrid.incidents.exfil import techniques_in

SHIPPED = [e.rule for e in RuleStore(builtin_rules()).current()[0]]
BY_ID = {r.id: r for r in SHIPPED}


def states(*rules: AnyRule, on: bool = True, shipped: bool = True) -> list[RuleState]:
    return [RuleState(r, on, shipped) for r in rules]


def status(found: Matrix, technique: str) -> str:
    return next(t.status for t in found.techniques if t.id == technique)


def own(technique: str) -> AnyRule:
    loaded = load_rule_text(
        "id: MY-1\nname: Mine\ntype: threshold\nseverity: low\nwindow: 5m\nthreshold: 1\n"
        f"technique: '{technique}'\nmatch: {{action: login}}\n"
    ).loaded
    assert loaded is not None
    return loaded.rule


def missing(rules: list[AnyRule]) -> list[str]:
    return [r.id for r in rules if not techniques_in(r.technique) or r.tactic is None]


def test_tel_06_t01_every_shipped_rule_has_a_technique_and_a_tactic() -> None:
    assert len(SHIPPED) >= 40
    assert missing(SHIPPED) == []
    assert missing([own("")]) == ["MY-1"]  # the check does notice one


def test_tel_06_every_technique_a_shipped_rule_names_has_a_bundled_name() -> None:
    named = {t for r in SHIPPED for t in techniques_in(r.technique)}
    assert named <= set(KNOWN)
    assert {tactic for _, tactic in KNOWN.values()} <= set(TACTICS)


def test_tel_06_t02_covered_against_the_top_techniques_of_the_report() -> None:
    every = {s.value for r in SHIPPED for s in r.sources}
    found = matrix(states(*SHIPPED), every, [])
    top = {t.id: t.status for t in found.techniques if t.top}
    assert set(top) == set(TOP)
    assert len(top) == 31
    assert top["T1078"] == top["T1110"] == top["T1567"] == top["T1490"] == "covered"
    assert top["T1003"] == top["T1566"] == top["T1059"] == "gap"
    assert found.count(top=True) == 31
    assert found.count(top=True, covered=True) == sum(1 for s in top.values() if s == "covered")
    assert found.count() == len(found.techniques)


def test_tel_06_status_follows_the_logs_and_the_switch() -> None:
    rule = BY_ID["DR-018"]
    assert status(matrix(states(rule), ["endpoint"], []), "T1219") == "covered"
    assert status(matrix(states(rule), ["idp"], []), "T1219") == "no_data"
    assert status(matrix(states(rule), [], []), "T1219") == "no_data"
    assert status(matrix(states(rule, on=False), ["endpoint"], []), "T1219") == "off"
    assert status(matrix([], ["endpoint"], []), "T1219") == "gap"


def test_tel_06_a_sequence_needs_the_logs_of_every_step() -> None:
    rule = BY_ID["DR-014"]
    assert needs(rule) == [{"endpoint"}, {"proxy"}]
    for arriving, lacking in (("endpoint", "proxy"), ("proxy", "endpoint")):
        found = matrix(states(rule), [arriving], [])
        assert status(found, "T1560") == "no_data"
        [technique] = [t for t in found.techniques if t.id == "T1560"]
        assert technique.missing_sources == [lacking]
    assert status(matrix(states(rule), ["endpoint", "proxy"], []), "T1567") == "covered"


def test_tel_06_a_sub_technique_counts_for_the_one_above_it() -> None:
    rule = BY_ID["DR-011"]
    found = matrix(states(rule), ["idp"], [(rule.technique, 4)])
    assert {t.id: t.alerts_30d for t in found.techniques if t.alerts_30d} == {
        "T1078": 4,
        "T1078.004": 4,
    }


@pytest.mark.parametrize(
    ("written", "name"),
    [("T1499 Endpoint Denial of Service", "Endpoint Denial of Service"), ("T9999", "T9999")],
)
def test_tel_06_a_rule_of_their_own_brings_its_own_name(written: str, name: str) -> None:
    found = matrix(states(own(written), shipped=False), ["idp"], [])
    [technique] = [t for t in found.techniques if t.id == written[:5]]
    assert (technique.name, technique.top, technique.status) == (name, False, "covered")
    assert found.rules_without_technique == []


def test_tel_06_their_rules_without_a_technique_are_named() -> None:
    found = matrix(states(own(""), shipped=False), [], [])
    assert found.rules_without_technique == ["MY-1"]
