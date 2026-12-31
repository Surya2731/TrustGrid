"""IDN-05: one row of a roles file."""

from typing import Any

import pytest

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.permissions import ROLE_COLUMNS, parse_role

LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=1000)


def parse(**columns: Any):  # noqa: ANN201
    row = {"source": "entra", "external_id": "u1", "role": "Global Administrator", **columns}
    return parse_role(2, row, LIMITS)


def test_idn_05_a_minimal_row_gives_the_key_and_the_role_only() -> None:
    parsed = parse().parsed
    assert parsed is not None
    assert parsed.fields == {
        "source": "entra",
        "external_id": "u1",
        "role": "Global Administrator",
    }


def test_idn_05_all_columns_are_read() -> None:
    parsed = parse(
        scope="tenant",
        granted_at="2025-01-02T03:04:05Z",
        expires_at="2026-06-01T00:00:00+00:00",
        last_used="2026-05-01T00:00:00Z",
    ).parsed
    assert parsed is not None
    f = parsed.fields
    assert f["scope"] == "tenant"
    assert f["granted_at"].isoformat() == "2025-01-02T03:04:05+00:00"
    assert f["expires_at"].isoformat() == "2026-06-01T00:00:00+00:00"
    assert f["last_used"].isoformat() == "2026-05-01T00:00:00+00:00"
    assert f["usage_known"] is True


def test_idn_05_a_blank_expiry_means_no_expiry_and_a_missing_column_says_nothing() -> None:
    assert parse(expires_at="").parsed.fields["expires_at"] is None  # type: ignore[union-attr]
    assert "expires_at" not in parse().parsed.fields  # type: ignore[union-attr]


def test_idn_05_last_used_has_the_same_three_meanings_as_for_permissions() -> None:
    blank = parse(last_used="").parsed.fields  # type: ignore[union-attr]
    assert (blank["last_used"], blank["usage_known"]) == (None, True)
    assert "usage_known" not in parse().parsed.fields  # type: ignore[union-attr]


@pytest.mark.parametrize("column", ["source", "external_id", "role"])
def test_idn_05_the_key_and_the_role_are_required(column: str) -> None:
    result = parse(**{column: " "})
    assert [(e.field, e.code) for e in result.errors] == [(column, "missing_field")]


@pytest.mark.parametrize("column", ["granted_at", "expires_at", "last_used"])
def test_idn_05_a_bad_date_is_a_row_error_naming_the_column(column: str) -> None:
    result = parse(**{column: "next tuesday"})
    assert [(e.field, e.code) for e in result.errors] == [(column, "invalid_date")]
    assert "next tuesday" not in result.errors[0].message


def test_idn_05_text_rules_match_the_other_files() -> None:
    assert [e.code for e in parse(role="a\nb").errors] == ["control_character"]
    assert [e.code for e in parse(role="r" * 256).errors] == ["too_long"]
    assert parse(role="=1+1").parsed.neutralized == 1  # type: ignore[union-attr]


def test_idn_05_a_permission_column_is_not_a_role_column() -> None:
    result = parse(permission="s3:Get")
    assert result.parsed is not None
    assert "permission" not in result.parsed.fields
    assert "permission" not in ROLE_COLUMNS
    assert set(ROLE_COLUMNS) == {
        "source", "external_id", "role", "scope", "granted_at", "expires_at", "last_used",
    }  # fmt: skip
