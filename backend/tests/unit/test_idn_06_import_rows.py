"""IDN-06: rows of a credentials file, and the AWS credential report."""

from typing import Any

import pytest

from trustgrid.ingest.credential_formats import expand_aws_credential_report
from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.permissions import CREDENTIAL_COLUMNS, looks_like_secret, parse_credential

LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=1000)


def parse(**columns: Any):  # noqa: ANN201
    row = {
        "source": "aws",
        "external_id": "alice",
        "credential_id": "AKIAIOSFODNN7EXAMPLE",
        **columns,
    }
    return parse_credential(2, row, LIMITS)


def test_idn_06_a_minimal_row_gives_the_key_and_the_credential_only() -> None:
    parsed = parse().parsed
    assert parsed is not None
    assert parsed.fields == {
        "source": "aws",
        "external_id": "alice",
        "credential_id": "AKIAIOSFODNN7EXAMPLE",
    }


def test_idn_06_all_columns_are_read() -> None:
    parsed = parse(
        type="Access_Key",
        issued_at="2025-01-02T03:04:05Z",
        last_used="2026-05-01T00:00:00Z",
        active="false",
    ).parsed
    assert parsed is not None
    f = parsed.fields
    assert (f["type"], f["active"], f["usage_known"]) == ("access_key", False, True)
    assert f["issued_at"].isoformat() == "2025-01-02T03:04:05+00:00"
    assert f["last_used"].isoformat() == "2026-05-01T00:00:00+00:00"


def test_idn_06_blank_cells_clear_and_missing_columns_say_nothing() -> None:
    f = parse(issued_at="", last_used="").parsed.fields  # type: ignore[union-attr]
    assert (f["issued_at"], f["last_used"], f["usage_known"]) == (None, None, True)
    g = parse().parsed.fields  # type: ignore[union-attr]
    assert not {"issued_at", "last_used", "usage_known", "active", "type"} & set(g)


def test_idn_06_a_blank_active_cell_means_active() -> None:
    assert parse(active="").parsed.fields["active"] is True  # type: ignore[union-attr]


@pytest.mark.parametrize("active", ["maybe", "2", "enabled"])
def test_idn_06_a_bad_active_value_is_a_row_error(active: str) -> None:
    result = parse(active=active)
    assert [(e.field, e.code) for e in result.errors] == [("active", "invalid_value")]


def test_idn_06_the_type_must_be_a_known_one() -> None:
    assert [(e.field, e.code) for e in parse(type="magic").errors] == [("type", "invalid_value")]
    assert "magic" not in parse(type="magic").errors[0].message
    for kind in ("password", "api_key", "token", "certificate", "ssh_key", "other"):
        assert parse(type=kind).parsed is not None


@pytest.mark.parametrize("column", ["issued_at", "last_used"])
def test_idn_06_a_bad_date_is_a_row_error(column: str) -> None:
    result = parse(**{column: "soon"})
    assert [(e.field, e.code) for e in result.errors] == [(column, "invalid_date")]


@pytest.mark.parametrize("column", ["source", "external_id", "credential_id"])
def test_idn_06_the_key_and_the_credential_are_required(column: str) -> None:
    assert [(e.field, e.code) for e in parse(**{column: ""}).errors] == [(column, "missing_field")]


# Secrets are refused ----------------------------------------------------------
@pytest.mark.parametrize(
    "value",
    [
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",  # the shape of an AWS secret access key
        "ghp_" + "a" * 36,
        "github_pat_11ABCDEFG0123456789",
        "xoxb-123456789012-abcdefghij",
        "sk-" + "a" * 40,
        "glpat-abcdefghijklmnopqrst",
        "AIzaSyA1234567890abcdefghijklmnopqrstu",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
    ],
)
def test_idn_06_a_value_that_looks_like_a_secret_is_refused_and_never_echoed(value: str) -> None:
    assert looks_like_secret(value) is True
    result = parse(credential_id=value)
    assert result.parsed is None
    assert [(e.field, e.code) for e in result.errors] == [("credential_id", "looks_like_secret")]
    assert value not in result.errors[0].message


@pytest.mark.parametrize(
    "value",
    [
        "AKIAIOSFODNN7EXAMPLE",  # an access key id is an identifier, not the secret
        "access_key_1",
        "password",
        "0123456789abcdef0123456789abcdef01234567",  # a certificate thumbprint
        "9F2A6B1C-3D4E-4F50-8A91-0B2C3D4E5F60",
        "svc-deploy-key",
    ],
)
def test_idn_06_identifiers_are_accepted(value: str) -> None:
    assert looks_like_secret(value) is False
    assert parse(credential_id=value).parsed is not None


def test_idn_06_an_identifier_with_spaces_or_newlines_is_refused() -> None:
    for value in ("-----BEGIN PRIVATE KEY-----", "two words", "a\nb"):
        assert parse(credential_id=value).parsed is None, value


def test_idn_06_an_identifier_longer_than_128_characters_is_refused() -> None:
    assert [e.code for e in parse(credential_id="k" * 129).errors] == ["too_long"]


def test_idn_06_formula_text_is_defused() -> None:
    assert parse(credential_id="=cmd|calc").parsed.neutralized == 1  # type: ignore[union-attr]


def test_idn_06_the_known_columns_are_listed() -> None:
    assert set(CREDENTIAL_COLUMNS) == {
        "source", "external_id", "credential_id", "type", "issued_at", "last_used", "active",
        "fingerprint", "environment",
    }  # fmt: skip


# The AWS credential report ----------------------------------------------------------
AWS_ROW = {
    "user": "alice",
    "arn": "arn:aws:iam::123456789012:user/alice",
    "password_enabled": "true",
    "password_last_used": "2026-03-01T08:00:00+00:00",
    "password_last_changed": "2025-01-01T00:00:00+00:00",
    "access_key_1_active": "true",
    "access_key_1_last_rotated": "2025-06-01T00:00:00+00:00",
    "access_key_1_last_used_date": "2026-02-20T00:00:00+00:00",
    "access_key_2_active": "false",
    "access_key_2_last_rotated": "N/A",
    "access_key_2_last_used_date": "N/A",
}


def by_id(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {r["credential_id"]: r for r in rows}


def test_idn_06_one_aws_report_row_becomes_its_credentials() -> None:
    rows = by_id(expand_aws_credential_report(AWS_ROW, "aws"))
    assert set(rows) == {
        "access_key_1",
        "password",
    }  # the empty second key slot is not a credential
    key = rows["access_key_1"]
    assert key == {
        "source": "aws",
        "external_id": "arn:aws:iam::123456789012:user/alice",
        "credential_id": "access_key_1",
        "type": "access_key",
        "issued_at": "2025-06-01T00:00:00+00:00",
        "last_used": "2026-02-20T00:00:00+00:00",
        "active": "true",
    }
    password = rows["password"]
    assert (password["type"], password["issued_at"], password["last_used"]) == (
        "password",
        "2025-01-01T00:00:00+00:00",
        "2026-03-01T08:00:00+00:00",
    )


def test_idn_06_na_means_never_used_and_an_unknown_date_is_left_empty() -> None:
    row = {
        **AWS_ROW,
        "access_key_2_active": "true",
        "access_key_2_last_rotated": "N/A",
        "access_key_2_last_used_date": "N/A",
    }
    key2 = by_id(expand_aws_credential_report(row, "aws"))["access_key_2"]
    assert (key2["issued_at"], key2["last_used"]) == (
        "",
        "",
    )  # blank last_used: reported, never used


def test_idn_06_an_inactive_key_is_kept_as_inactive() -> None:
    row = {
        **AWS_ROW,
        "access_key_2_active": "false",
        "access_key_2_last_rotated": "2024-01-01T00:00:00+00:00",
    }
    key2 = by_id(expand_aws_credential_report(row, "aws"))["access_key_2"]
    assert key2["active"] == "false"


def test_idn_06_no_password_means_no_password_credential() -> None:
    rows = by_id(expand_aws_credential_report({**AWS_ROW, "password_enabled": "false"}, "aws"))
    assert "password" not in rows
    root = {
        **AWS_ROW,
        "password_enabled": "not_supported",
        "password_last_changed": "not_supported",
    }
    assert "password" not in by_id(expand_aws_credential_report(root, "aws"))


def test_idn_06_a_password_with_no_change_date_has_an_empty_date() -> None:
    row = {**AWS_ROW, "password_last_changed": "N/A", "password_last_used": "no_information"}
    password = by_id(expand_aws_credential_report(row, "aws"))["password"]
    assert (password["issued_at"], password["last_used"]) == ("", "")


def test_idn_06_a_row_without_credentials_gives_nothing() -> None:
    quiet = {"user": "x", "arn": "arn:aws:iam::1:user/x", "password_enabled": "false",
             "access_key_1_active": "false", "access_key_1_last_rotated": "N/A",
             "access_key_2_active": "false", "access_key_2_last_rotated": "N/A"}  # fmt: skip
    assert expand_aws_credential_report(quiet, "aws") == []


def test_idn_06_a_row_without_an_arn_or_date_columns_is_passed_on_and_says_nothing_of_dates() -> (
    None
):
    rows = expand_aws_credential_report({"user": "x", "access_key_1_active": "true"}, "aws")
    assert rows == [
        {"source": "aws", "credential_id": "access_key_1", "type": "access_key", "active": "true"}
    ]
