"""TEL-05: rule files are read strictly, and every problem comes back with its line."""

import pytest

from trustgrid.detect.loader import MAX_RULE_BYTES, load_rule_text
from trustgrid.detect.rule import (
    BaselineRule,
    SequenceRule,
    Severity,
    ThresholdRule,
    format_duration,
    parse_duration,
)

GOOD = """id: R-1
name: Failed logins
severity: medium
type: threshold
match:
  action: login
  outcome: failure
group_by: actor.id
threshold: 10
window: 5m
"""


def errors(text: str) -> list[tuple[int, str, str]]:
    result = load_rule_text(text)
    assert result.loaded is None, "expected the rule to be refused"
    return [(e.line, e.path, e.message) for e in result.errors]


def test_tel_05_a_good_rule_loads_with_a_version() -> None:
    result = load_rule_text(GOOD)

    assert result.ok
    assert not result.errors
    assert result.loaded is not None
    rule = result.loaded.rule
    assert isinstance(rule, ThresholdRule)
    assert (rule.id, rule.threshold, rule.window_span.total_seconds()) == ("R-1", 10, 300)
    assert rule.severity is Severity.MEDIUM
    assert rule.enabled is True
    assert len(result.loaded.version) == 12
    assert load_rule_text(GOOD + "# edited\n").loaded.version != result.loaded.version  # type: ignore[union-attr]


def test_tel_05_t03_malformed_yaml_is_rejected_with_the_line_number() -> None:
    broken = "id: R-1\nname: x\nmatch: {action: [login\nthreshold: 3\n"

    (line, _, message), *_ = errors(broken)

    assert line >= 3
    assert message.startswith("not valid YAML")


def test_tel_05_t03_a_tab_or_bad_indent_is_rejected_with_its_line() -> None:
    bad = "id: R-1\nname: x\nmatch:\n\taction: login\n"

    ((line, _, message),) = errors(bad)

    assert line == 4
    assert "YAML" in message


@pytest.mark.parametrize(
    ("change", "line", "path"),
    [
        (("threshold: 10", "threshold: ten"), 9, "threshold"),
        (("threshold: 10", "threshold: 0"), 9, "threshold"),
        (("window: 5m", "window: 5 minutes"), 10, "window"),
        (("window: 5m", "window: 90d"), 10, "window"),
        (("severity: medium", "severity: urgent"), 3, "severity"),
        (("group_by: actor.id", "group_by: actor.nickname"), 8, "group_by"),
        (("  outcome: failure", "  colour: red"), 7, "match.colour"),
        (("type: threshold", "type: magic"), 4, "type"),
        (("id: R-1", "id: has space"), 1, "id"),
    ],
)
def test_tel_05_t03_each_mistake_points_at_its_line(
    change: tuple[str, str], line: int, path: str
) -> None:
    ((found_line, found_path, message),) = errors(GOOD.replace(*change))

    assert (found_line, found_path) == (line, path)
    assert message


def test_tel_05_a_misspelt_setting_is_an_error_and_the_real_one_is_missing() -> None:
    found = errors(GOOD.replace("threshold: 10", "treshold: 10"))

    assert [(line, path) for line, path, _ in found] == [(1, "threshold"), (9, "treshold")]


def test_tel_05_a_missing_required_setting_names_the_rule_start() -> None:
    ((line, path, message),) = errors(GOOD.replace("threshold: 10\n", ""))

    assert (line, path, message) == (1, "threshold", "this is required")


def test_tel_05_a_problem_inside_a_step_points_at_the_step() -> None:
    text = """id: S-1
name: seq
severity: high
type: sequence
group_by: actor.id
window: 10m
steps:
  - match: {action: a}
  - match: {action: b}
    key: nope
"""

    ((line, path, _),) = errors(text)

    assert (line, path) == (10, "steps.1.key")


def test_tel_05_a_sequence_needs_at_least_two_steps() -> None:
    text = (
        "id: S-1\nname: s\nseverity: low\ntype: sequence\ngroup_by: actor.id\nwindow: 5m\n"
        "steps:\n  - match: {action: a}\n"
    )

    ((line, path, _),) = errors(text)

    assert (line, path) == (7, "steps")


def test_tel_05_everything_found_is_reported_not_just_the_first() -> None:
    bad = GOOD.replace("threshold: 10", "threshold: 0").replace("window: 5m", "window: soon")

    found = errors(bad)

    assert [(line, path) for line, path, _ in found] == [(9, "threshold"), (10, "window")]


def test_tel_05_anchors_aliases_and_python_tags_are_refused() -> None:
    alias = GOOD.replace("action: login", "action: &a login").replace(
        "outcome: failure", "outcome: *a"
    )
    tagged = GOOD.replace("action: login", "action: !!python/object/apply:os.system [id]")

    assert "anchors and aliases" in errors(alias)[0][2]
    assert errors(tagged)[0][2].startswith("not valid YAML")


def test_tel_05_something_that_is_not_a_mapping_or_is_too_big_is_refused() -> None:
    assert errors("- just\n- a list\n")[0][:2] == (1, "")
    assert errors("just text")[0][:2] == (1, "")
    assert errors("")[0][:2] == (1, "")
    assert "at most" in errors("x: " + "y" * MAX_RULE_BYTES)[0][2]


def test_tel_05_the_kinds_of_rule() -> None:
    sequence = load_rule_text(
        "id: S\nname: s\nseverity: low\ntype: sequence\ngroup_by: actor.id\nwindow: 1h\n"
        "steps:\n  - match: {action: a}\n  - match: {action: b}\n    different: [geo.country]\n"
    ).loaded
    baseline = load_rule_text(
        "id: B\nname: b\nseverity: low\ntype: baseline\nmatch: {action: a}\ngroup_by: actor.id\n"
        "bucket: 1h\nhistory: 24\nsigma: 3\nmin_count: 20\n"
    ).loaded

    assert sequence is not None
    assert isinstance(sequence.rule, SequenceRule)
    assert sequence.rule.steps[1].different == ("geo.country",)
    assert baseline is not None
    assert isinstance(baseline.rule, BaselineRule)
    assert baseline.rule.needed_history == 12
    assert baseline.rule.bucket_span.total_seconds() == 3600


def test_tel_05_baseline_min_history_cannot_exceed_history() -> None:
    text = (
        "id: B\nname: b\nseverity: low\ntype: baseline\nmatch: {action: a}\ngroup_by: actor.id\n"
        "bucket: 1h\nhistory: 12\nmin_history: 20\nsigma: 3\nmin_count: 20\n"
    )

    assert "min_history" in errors(text)[0][2]


@pytest.mark.parametrize(
    ("text", "seconds"), [("30s", 30), ("5m", 300), ("2h", 7200), ("1d", 86400), (" 10m ", 600)]
)
def test_tel_05_durations(text: str, seconds: int) -> None:
    assert parse_duration(text).total_seconds() == seconds
    assert parse_duration(format_duration(parse_duration(text))) == parse_duration(text)


@pytest.mark.parametrize("text", ["", "5", "m5", "5 m", "0s", "31d", "-5m", "1.5h", "5min"])
def test_tel_05_bad_durations(text: str) -> None:
    with pytest.raises(ValueError, match=r"duration|between"):
        parse_duration(text)


def test_tel_05_loading_never_raises_on_odd_text() -> None:
    for text in (
        "\x00",
        "\ufeffid: x",
        "{{{{",
        "a: &x [*x]",
        "id: " + "[" * 5000,
        "\t\t",
        "---\n---\n",
    ):
        assert load_rule_text(text).loaded is None
