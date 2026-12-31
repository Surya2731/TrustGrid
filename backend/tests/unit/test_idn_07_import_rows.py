"""IDN-07: rows of an MFA file, the AWS credential report and the Entra registration report."""

from typing import Any

import pytest

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.mfa_formats import expand_aws_mfa, expand_entra_mfa
from trustgrid.ingest.permissions import MFA_COLUMNS, parse_mfa

LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=1000)


def parse(**columns: Any):  # noqa: ANN201
    row = {"source": "entra", "external_id": "u-1", "method": "fido2", **columns}
    return parse_mfa(2, row, LIMITS)


def test_idn_07_a_minimal_row_gives_the_key_and_the_method() -> None:
    parsed = parse().parsed
    assert parsed is not None
    assert parsed.fields == {"source": "entra", "external_id": "u-1", "method": "fido2"}


def test_idn_07_the_method_is_lower_cased_and_must_be_known() -> None:
    assert parse(method=" FIDO2 ").parsed.fields["method"] == "fido2"  # type: ignore[union-attr]
    for name in ("sms", "voice", "email", "push", "totp", "hardware_otp", "certificate", "none"):
        assert parse(method=name).parsed is not None, name
    bad = parse(method="telepathy")
    assert [(e.field, e.code) for e in bad.errors] == [("method", "invalid_value")]
    assert "telepathy" not in bad.errors[0].message


def test_idn_07_active_defaults_and_accepts_words() -> None:
    assert "active" not in parse().parsed.fields  # type: ignore[union-attr]
    assert parse(active="false").parsed.fields["active"] is False  # type: ignore[union-attr]
    assert parse(active="").parsed.fields["active"] is True  # type: ignore[union-attr]
    assert [(e.field, e.code) for e in parse(active="maybe").errors] == [
        ("active", "invalid_value")
    ]


@pytest.mark.parametrize("column", ["source", "external_id", "method"])
def test_idn_07_the_key_and_the_method_are_required(column: str) -> None:
    assert [(e.field, e.code) for e in parse(**{column: ""}).errors] == [(column, "missing_field")]


def test_idn_07_the_known_columns_are_listed() -> None:
    assert set(MFA_COLUMNS) == {"source", "external_id", "method", "active"}


# AWS credential report ----------------------------------------------------------
ARN = "arn:aws:iam::123456789012:user/alice"


def test_idn_07_aws_mfa_active_is_mfa_of_an_unreported_kind() -> None:
    rows = expand_aws_mfa({"user": "alice", "arn": ARN, "mfa_active": "true"}, "aws")
    assert rows == [{"source": "aws", "external_id": ARN, "method": "other", "active": "true"}]


def test_idn_07_aws_no_mfa_is_an_explicit_none() -> None:
    rows = expand_aws_mfa({"user": "alice", "arn": ARN, "mfa_active": "false"}, "aws")
    assert [r["method"] for r in rows] == ["none"]


def test_idn_07_an_aws_row_without_a_usable_flag_is_passed_on_to_be_reported() -> None:
    rows = expand_aws_mfa({"user": "alice", "arn": ARN, "mfa_active": "N/A"}, "aws")
    assert rows == [{"source": "aws", "external_id": ARN}]  # no method: reported as missing
    no_arn = expand_aws_mfa({"user": "alice", "mfa_active": "true"}, "aws")
    assert no_arn == [{"source": "aws", "method": "other", "active": "true"}]


# Entra registration report ----------------------------------------------------------
def entra(*methods: str, **more: Any) -> list[dict[str, Any]]:
    return expand_entra_mfa({"id": "u-1", "methodsRegistered": list(methods), **more}, "entra")


def methods_of(rows: list[dict[str, Any]]) -> list[str]:
    return sorted(r["method"] for r in rows)


def test_idn_07_entra_methods_are_translated() -> None:
    rows = entra(
        "mobilePhone",
        "alternateMobilePhone",
        "officePhone",
        "email",
        "fido2",
        "windowsHelloForBusiness",
        "microsoftAuthenticatorPush",
        "microsoftAuthenticatorPasswordless",
        "softwareOneTimePasscode",
        "hardwareOneTimePasscode",
    )
    assert methods_of(rows) == sorted(
        ["sms", "voice", "email", "fido2", "passkey", "push", "totp", "hardware_otp"]
    )  # duplicates (two phones, two authenticator kinds) are one method each
    assert all(r["source"] == "entra" and r["external_id"] == "u-1" for r in rows)
    assert all(r["active"] == "true" for r in rows)


def test_idn_07_entra_ways_that_are_not_mfa_are_left_out() -> None:
    assert methods_of(entra("temporaryAccessPass", "securityQuestion", "password")) == ["none"]
    assert methods_of(entra("temporaryAccessPass", "fido2")) == ["fido2"]


def test_idn_07_entra_no_methods_is_an_explicit_none() -> None:
    assert methods_of(entra()) == ["none"]


def test_idn_07_an_unrecognised_entra_method_is_mfa_of_an_unreported_kind() -> None:
    assert methods_of(entra("somethingNew")) == ["other"]


def test_idn_07_an_entra_row_without_the_list_is_passed_on_to_be_reported() -> None:
    assert expand_entra_mfa({"id": "u-1"}, "entra") == [{"source": "entra", "external_id": "u-1"}]
    odd = expand_entra_mfa({"id": "u-1", "methodsRegistered": "fido2"}, "entra")
    assert odd == [{"source": "entra", "external_id": "u-1"}]
