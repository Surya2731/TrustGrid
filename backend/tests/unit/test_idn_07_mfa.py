"""IDN-07: MFA strength, gaps and coverage."""

import pytest

from trustgrid.identity.mfa import (
    MfaAnalysis,
    analyze_mfa,
    method_strength,
    summarize_coverage,
)
from trustgrid.schemas.mfa import METHOD_ORDER, MfaMethod

ADMIN = "holds an administrator role"


def run(*methods: str, privileged: str | None = None, enabled: bool = True) -> MfaAnalysis:
    rows = [
        MfaMethod(identity_id="i-1", method=m.removeprefix("-"), active=not m.startswith("-"))  # type: ignore[arg-type]
        for m in methods
    ]
    return analyze_mfa(rows, privileged_basis=privileged, enabled=enabled)


# The four acceptance tests ----------------------------------------------------------
def test_idn_07_t01_an_admin_without_phishing_resistant_mfa_is_flagged() -> None:
    result = run("totp", privileged=ADMIN)
    assert result.state == "standard"
    assert result.finding is not None
    assert (result.finding.rule, result.finding.severity) == (
        "mfa.admin_not_phishing_resistant",
        "medium",
    )
    assert "totp" in result.finding.reason
    assert "security key" in result.finding.recommendation.lower()


def test_idn_07_t02_a_fido2_admin_is_compliant() -> None:
    result = run("fido2", privileged=ADMIN)
    assert (result.state, result.finding) == ("phishing_resistant", None)


def test_idn_07_t03_sms_is_weak() -> None:
    result = run("sms")
    assert result.state == "weak"
    assert result.finding is not None
    assert (result.finding.rule, result.finding.severity) == ("mfa.weak", "low")
    assert "sms" in result.finding.reason


def test_idn_07_t04_coverage_is_80_percent_with_a_breakdown_by_method() -> None:
    best = ["totp"] * 50 + ["sms"] * 20 + ["fido2"] * 10 + ["none"] * 20
    coverage = summarize_coverage(best, unknown=0)
    assert (coverage.known, coverage.with_mfa, coverage.without_mfa) == (100, 80, 20)
    assert coverage.coverage_percent == 80.0
    assert coverage.by_method == {"fido2": 10, "totp": 50, "sms": 20, "none": 20}
    assert coverage.by_strength == {
        "phishing_resistant": 10,
        "standard": 50,
        "weak": 20,
        "none": 20,
    }


# Ranking ----------------------------------------------------------
def test_idn_07_phishing_resistant_methods_rank_highest_and_sms_lowest() -> None:
    assert METHOD_ORDER[:3] == ("fido2", "passkey", "certificate")
    assert METHOD_ORDER[-1] == "sms"
    ranks = [method_strength(m) for m in METHOD_ORDER]
    assert ranks == sorted(ranks, reverse=True)


@pytest.mark.parametrize(
    ("method", "tier"),
    [
        ("fido2", "phishing_resistant"),
        ("passkey", "phishing_resistant"),
        ("certificate", "phishing_resistant"),
        ("hardware_otp", "standard"),
        ("totp", "standard"),
        ("other", "standard"),
        ("push", "weak"),
        ("voice", "weak"),
        ("email", "weak"),
        ("sms", "weak"),
    ],
)
def test_idn_07_each_method_has_a_tier(method: str, tier: str) -> None:
    assert run(method).state == tier


def test_idn_07_the_strongest_method_decides() -> None:
    result = run("sms", "totp", "fido2")
    assert (result.state, result.best_method) == ("phishing_resistant", "fido2")
    assert result.methods == ["fido2", "totp", "sms"]
    assert run("sms", "push").best_method == "push"


# Severity ----------------------------------------------------------
@pytest.mark.parametrize(
    ("methods", "privileged", "rule", "severity"),
    [
        (["none"], None, "mfa.none", "medium"),
        (["none"], ADMIN, "mfa.none", "high"),
        (["sms"], None, "mfa.weak", "low"),
        (["sms"], ADMIN, "mfa.weak", "high"),
        (["push"], ADMIN, "mfa.weak", "high"),
        (["totp"], ADMIN, "mfa.admin_not_phishing_resistant", "medium"),
        (["hardware_otp"], ADMIN, "mfa.admin_not_phishing_resistant", "medium"),
    ],
)
def test_idn_07_severity(
    methods: list[str], privileged: str | None, rule: str, severity: str
) -> None:
    finding = run(*methods, privileged=privileged).finding
    assert finding is not None
    assert (finding.rule, finding.severity) == (rule, severity)


@pytest.mark.parametrize(
    "methods", [["totp"], ["hardware_otp"], ["fido2"], ["passkey"], ["certificate"]]
)
def test_idn_07_an_ordinary_identity_with_real_mfa_is_fine(methods: list[str]) -> None:
    assert run(*methods).finding is None


def test_idn_07_mfa_of_an_unreported_kind_cannot_be_confirmed_for_an_admin() -> None:
    assert run("other").finding is None
    finding = run("other", privileged=ADMIN).finding
    assert finding is not None
    assert "not reported" in finding.reason
    assert finding.rule == "mfa.admin_not_phishing_resistant"


def test_idn_07_a_disabled_identity_is_low_and_says_so() -> None:
    finding = run("none", privileged=ADMIN, enabled=False).finding
    assert finding is not None
    assert finding.severity == "low"
    assert "disabled" in finding.reason


def test_idn_07_the_reason_says_when_the_identity_is_privileged_but_not_who() -> None:
    finding = run("none", privileged=ADMIN).finding
    assert finding is not None
    assert "privileged" in finding.reason
    assert "i-1" not in finding.reason


# States ----------------------------------------------------------
def test_idn_07_no_data_is_unknown_never_fine_and_never_a_finding() -> None:
    result = run()
    assert (result.state, result.finding, result.best_method, result.methods) == (
        "unknown",
        None,
        None,
        [],
    )


def test_idn_07_an_explicit_none_means_no_mfa() -> None:
    result = run("none")
    assert (result.state, result.best_method, result.methods) == ("none", None, [])


def test_idn_07_none_is_ignored_when_a_real_method_exists() -> None:
    result = run("none", "totp")
    assert (result.state, result.best_method) == ("standard", "totp")


def test_idn_07_a_method_turned_off_does_not_count() -> None:
    result = run("-fido2", "sms")
    assert (result.state, result.best_method) == ("weak", "sms")
    all_off = run("-fido2")
    assert (all_off.state, all_off.finding is not None) == ("none", True)


# Coverage ----------------------------------------------------------
def test_idn_07_unknown_identities_are_counted_apart() -> None:
    coverage = summarize_coverage(["totp", "none"], unknown=8)
    assert (coverage.applicable, coverage.known, coverage.unknown) == (10, 2, 8)
    assert coverage.coverage_percent == 50.0
    assert coverage.reported_percent == 20.0


def test_idn_07_coverage_with_no_data_has_no_percentage() -> None:
    coverage = summarize_coverage([], unknown=5)
    assert (coverage.known, coverage.coverage_percent, coverage.reported_percent) == (0, None, 0.0)
    empty = summarize_coverage([], unknown=0)
    assert (empty.applicable, empty.coverage_percent, empty.reported_percent) == (0, None, None)


def test_idn_07_percentages_are_rounded_to_one_decimal() -> None:
    assert summarize_coverage(["totp", "none", "none"], unknown=0).coverage_percent == 33.3


def test_idn_07_a_method_that_is_not_known_is_an_error() -> None:
    with pytest.raises(ValueError, match="method"):
        summarize_coverage(["telepathy"], unknown=0)
