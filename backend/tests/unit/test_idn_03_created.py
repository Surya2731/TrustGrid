"""IDN-03: the account creation date, needed to judge accounts that have never signed in."""

from typing import Any

import pytest

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.formats import get_format
from trustgrid.ingest.identities import parse_identity

LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=1000)


def parse(**columns: Any):  # noqa: ANN201
    base = {"source": "hr", "external_id": "u1", "name": "U One"}
    return parse_identity(1, {**base, **columns}, LIMITS)


def test_idn_03_the_generic_file_reads_account_created() -> None:
    result = parse(account_created="2026-01-02T03:04:05Z")
    assert result.parsed is not None
    assert result.parsed.fields["account_created"].isoformat() == "2026-01-02T03:04:05+00:00"


def test_idn_03_an_empty_account_created_clears_it() -> None:
    result = parse(account_created="")
    assert result.parsed is not None
    assert result.parsed.fields["account_created"] is None


@pytest.mark.parametrize("value", ["yesterday", "2026-01-02", "2026-01-02T03:04:05", "13/13/2026"])
def test_idn_03_a_bad_account_created_is_a_row_error_naming_the_column(value: str) -> None:
    result = parse(account_created=value)
    assert result.parsed is None
    assert [(e.field, e.code) for e in result.errors] == [("account_created", "invalid_date")]
    assert "account_created" in result.errors[0].message


def test_idn_03_a_file_without_the_column_leaves_the_stored_date_alone() -> None:
    result = parse()
    assert result.parsed is not None
    assert "account_created" not in result.parsed.fields


# Active Directory ------------------------------------------------------------------------------
def ad(**more: str) -> dict[str, Any]:
    return get_format("active_directory").transform({"SamAccountName": "jdoe", **more}, "ad")


def test_idn_03_ad_generalized_time_becomes_iso() -> None:
    out = ad(whenCreated="20240301120000.0Z")
    assert out["account_created"] == "2024-03-01T12:00:00+00:00"
    assert "whenCreated" not in out


def test_idn_03_ad_iso_time_passes_through() -> None:
    assert ad(WhenCreated="2024-03-01T12:00:00Z")["account_created"] == "2024-03-01T12:00:00Z"


def test_idn_03_ad_blank_when_created_clears() -> None:
    assert ad(whenCreated="")["account_created"] == ""


def test_idn_03_ad_without_when_created_says_nothing() -> None:
    assert "account_created" not in ad()


def test_idn_03_ad_unreadable_when_created_is_passed_on_to_be_reported() -> None:
    assert ad(whenCreated="3/1/2024 12:00 PM")["account_created"] == "3/1/2024 12:00 PM"
    assert ad(whenCreated="20241301120000.0Z")["account_created"] == "20241301120000.0Z"


# Entra ID and AWS ------------------------------------------------------------------------------
def test_idn_03_entra_created_date_time() -> None:
    out = get_format("entra_id").transform(
        {"id": "e1", "displayName": "A B", "createdDateTime": "2025-02-03T04:05:06Z"}, "entra"
    )
    assert out["account_created"] == "2025-02-03T04:05:06Z"
    assert "createdDateTime" not in out


def test_idn_03_aws_user_creation_time() -> None:
    out = get_format("aws_iam").transform(
        {
            "user": "alice",
            "arn": "arn:aws:iam::1:user/alice",
            "user_creation_time": "2021-05-01T00:00:00+00:00",
        },
        "aws",
    )
    assert out["account_created"] == "2021-05-01T00:00:00+00:00"
    assert "user_creation_time" not in out
