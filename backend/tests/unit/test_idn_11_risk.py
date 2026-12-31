"""IDN-11: a weighted, explainable risk score per identity and for the organization."""

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from helpers import make_settings
from trustgrid.identity.risk import (
    CATEGORIES,
    DEFAULT_WEIGHTS,
    Factor,
    level_of,
    score_factors,
    summarize_scores,
)

HIGH_MFA = Factor("mfa", "mfa.none", "high", "No multi-factor authentication is enrolled")
STANDING = Factor("roles", "roles.standing", "high", "Standing administrator role")
OLD_KEY = Factor("credentials", "credentials.overdue", "medium", "A key is 400 days old")
STALE = Factor("stale", "stale.unused", "low", "Unused for 120 days")


def test_idn_11_t01_the_same_inputs_give_the_same_score() -> None:
    factors = [HIGH_MFA, STANDING, OLD_KEY]

    first = score_factors(factors)
    second = score_factors(list(reversed(factors)))

    assert first == second  # the order the checks ran in does not matter


def test_idn_11_t02_the_score_says_which_findings_made_it_and_by_how_much() -> None:
    result = score_factors([HIGH_MFA, STANDING, OLD_KEY])

    assert [c.category for c in result.contributions] == ["mfa", "roles", "credentials"] or {
        c.category for c in result.contributions
    } == {"mfa", "roles", "credentials"}
    for c in result.contributions:
        assert c.weight == DEFAULT_WEIGHTS[c.category]
        assert c.reason  # words a person can read
        assert c.points > 0
    assert sum(c.points for c in result.contributions) == pytest.approx(result.score, abs=1.5)
    # The biggest contributor comes first, so the first line is the first thing to fix.
    points = [c.points for c in result.contributions]
    assert points == sorted(points, reverse=True)


def test_idn_11_t03_the_score_stays_between_0_and_100() -> None:
    everything = [Factor(c, f"{c}.x", "high", "x") for c in CATEGORIES]

    assert score_factors([]).score == 0
    assert 0 < score_factors(everything).score <= 100
    assert score_factors(everything, dict.fromkeys(CATEGORIES, 100)).score == 100


@given(
    st.lists(
        st.builds(
            Factor,
            category=st.sampled_from(CATEGORIES),
            rule=st.just("r"),
            severity=st.sampled_from(["high", "medium", "low", "info"]),
            reason=st.just("x"),
        ),
        max_size=40,
    ),
    st.dictionaries(st.sampled_from(CATEGORIES), st.integers(0, 100)),
)
def test_idn_11_t03_property_any_findings_and_any_weights_stay_in_bounds(
    factors: list[Factor], weights: dict[str, int]
) -> None:
    result = score_factors(factors, weights)

    assert 0 <= result.score <= 100
    assert all(c.points >= 0 for c in result.contributions)


def test_idn_11_t04_changing_one_weight_changes_the_score() -> None:
    factors = [HIGH_MFA, STANDING]
    before = score_factors(factors).score

    heavier = score_factors(factors, {"mfa": 60}).score
    lighter = score_factors(factors, {"mfa": 5}).score
    off = score_factors(factors, {"mfa": 0})

    assert lighter < before < heavier
    assert [c.category for c in off.contributions] == ["roles"]  # a weight of 0 switches it off


def test_idn_11_t04_the_weights_come_from_a_setting() -> None:
    settings = make_settings(risk_weights="mfa=60,stale=0")

    assert settings.risk_weights == {"mfa": 60, "stale": 0}
    assert make_settings().risk_weights == {}


@pytest.mark.parametrize(
    "bad", ["mfa=101", "mfa=-1", "nonsense=10", "mfa", "mfa=ten", "mfa=10,mfa=20"]
)
def test_idn_11_a_bad_weight_is_refused_when_the_app_starts(bad: str) -> None:
    with pytest.raises((ValidationError, ValueError)):
        make_settings(risk_weights=bad)


def test_idn_11_a_worse_finding_never_lowers_the_score() -> None:
    mild = score_factors([Factor("mfa", "mfa.weak", "low", "x")]).score
    worse = score_factors([Factor("mfa", "mfa.none", "high", "x")]).score
    more = score_factors([Factor("mfa", "mfa.none", "high", "x"), STANDING]).score

    assert mild < worse < more


def test_idn_11_several_findings_in_one_category_count_once_at_their_worst() -> None:
    one = score_factors([Factor("credentials", "c.1", "high", "a")])
    three = score_factors(
        [
            Factor("credentials", "c.1", "high", "a"),
            Factor("credentials", "c.2", "medium", "b"),
            Factor("credentials", "c.3", "low", "c"),
        ]
    )

    assert three.score == one.score  # ten old keys are not ten times the risk
    assert three.contributions[0].findings == 3  # but the count is shown
    assert three.contributions[0].severity == "high"


def test_idn_11_severity_orders_the_points() -> None:
    def of(severity: str) -> int:
        return score_factors([Factor("mfa", "r", severity, "x")]).score  # type: ignore[arg-type]

    assert of("high") > of("medium") > of("low") > of("info") >= 0


def test_idn_11_a_break_glass_style_info_finding_barely_counts() -> None:
    assert score_factors([Factor("roles", "roles.standing", "info", "allowlisted")]).score <= 5


def test_idn_11_levels() -> None:
    assert [level_of(s) for s in (0, 1, 24, 25, 49, 50, 69, 70, 100)] == [
        "none",
        "low",
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
        "critical",
    ]


def test_idn_11_five_serious_findings_on_one_account_read_as_critical() -> None:
    five = [
        Factor(c, f"{c}.x", "high", "x")
        for c in ("mfa", "roles", "credentials", "permissions", "shared")
    ]

    result = score_factors(five)

    assert (
        result.level == "critical"
    )  # an administrator, no MFA, an old key, a wildcard, many devices


def test_idn_11_an_unknown_category_or_severity_is_an_error_not_a_zero() -> None:
    with pytest.raises(ValueError, match="category"):
        score_factors([Factor("nope", "r", "high", "x")])
    with pytest.raises(ValueError, match="severity"):
        score_factors([Factor("mfa", "r", "scary", "x")])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="weight"):
        score_factors([HIGH_MFA], {"nope": 10})


def test_idn_11_organization_summary() -> None:
    scores = [0, 0, 0, 10, 30, 55, 80, 100]

    summary = summarize_scores(scores)

    assert summary.identities == 8
    assert summary.score == round(sum(scores) / 8)
    assert summary.by_level == {"none": 3, "low": 1, "medium": 1, "high": 1, "critical": 2}
    assert summary.at_risk == 4  # medium or worse
    assert summary.at_risk_percent == 50.0


def test_idn_11_an_empty_estate_has_no_score_rather_than_a_perfect_one() -> None:
    summary = summarize_scores([])

    assert summary.identities == 0
    assert summary.score is None
    assert summary.at_risk_percent is None
