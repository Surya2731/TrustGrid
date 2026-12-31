"""IDN-04: one row of a permissions file."""

from typing import Any

import pytest

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.permissions import PERMISSION_COLUMNS, parse_permission

LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=1000)


def parse(**columns: Any):  # noqa: ANN201
    row = {"source": "aws", "external_id": "alice", "permission": "s3:GetObject", **columns}
    return parse_permission(2, row, LIMITS)


def test_idn_04_a_minimal_row_gives_the_key_and_the_permission_only() -> None:
    result = parse()
    assert result.parsed is not None
    assert result.parsed.fields == {
        "source": "aws",
        "external_id": "alice",
        "permission": "s3:GetObject",
    }


def test_idn_04_all_columns_are_read() -> None:
    result = parse(
        scope="arn:aws:s3:::reports/*",
        granted_at="2025-01-02T03:04:05Z",
        last_used="2026-05-01T00:00:00+00:00",
    )
    assert result.parsed is not None
    f = result.parsed.fields
    assert f["scope"] == "arn:aws:s3:::reports/*"
    assert f["granted_at"].isoformat() == "2025-01-02T03:04:05+00:00"
    assert f["last_used"].isoformat() == "2026-05-01T00:00:00+00:00"
    assert f["usage_known"] is True


def test_idn_04_a_blank_last_used_means_never_used_and_known() -> None:
    f = parse(last_used="").parsed.fields  # type: ignore[union-attr]
    assert (f["last_used"], f["usage_known"]) == (None, True)


def test_idn_04_a_missing_last_used_column_says_nothing_about_use() -> None:
    f = parse().parsed.fields  # type: ignore[union-attr]
    assert "last_used" not in f
    assert "usage_known" not in f


def test_idn_04_a_blank_scope_or_date_clears_them() -> None:
    f = parse(scope="", granted_at="").parsed.fields  # type: ignore[union-attr]
    assert (f["scope"], f["granted_at"]) == ("", None)


@pytest.mark.parametrize("column", ["source", "external_id", "permission"])
@pytest.mark.parametrize("value", ["", "   ", None])
def test_idn_04_the_key_and_permission_are_required(column: str, value: object) -> None:
    result = parse(**{column: value})
    assert result.parsed is None
    assert [(e.field, e.code) for e in result.errors] == [(column, "missing_field")]


@pytest.mark.parametrize("column", ["granted_at", "last_used"])
@pytest.mark.parametrize("value", ["yesterday", "2026-01-02", "2026-01-02T03:04:05", "99/99/9999"])
def test_idn_04_a_bad_date_is_a_row_error_naming_the_column(column: str, value: str) -> None:
    result = parse(**{column: value})
    assert result.parsed is None
    assert [(e.field, e.code) for e in result.errors] == [(column, "invalid_date")]
    assert column in result.errors[0].message
    assert value not in result.errors[0].message  # messages never echo the submitted value


def test_idn_04_text_is_trimmed_and_checked_like_identity_text() -> None:
    assert parse(permission="  s3:GetObject  ").parsed.fields["permission"] == "s3:GetObject"  # type: ignore[union-attr]
    for bad in ("s3:Get\nObject", "s3:‮Get", "a\x00b"):
        result = parse(permission=bad)
        assert [e.code for e in result.errors] == ["control_character"], bad


def test_idn_04_formula_text_is_defused_and_counted() -> None:
    result = parse(permission="=cmd|' /C calc'!A0")
    assert result.parsed is not None
    assert not result.parsed.fields["permission"].startswith("=")
    assert result.parsed.neutralized == 1


def test_idn_04_too_long_values_are_rejected() -> None:
    assert [e.code for e in parse(permission="p" * 256).errors] == ["too_long"]
    assert [e.code for e in parse(scope="s" * 256).errors] == ["too_long"]
    assert [e.code for e in parse(source="a" * 65).errors] == ["too_long"]


def test_idn_04_values_must_be_text() -> None:
    assert [e.code for e in parse(permission=5).errors] == ["invalid_value"]
    assert [e.code for e in parse(scope=["*"]).errors] == ["invalid_value"]


def test_idn_04_unknown_columns_are_ignored_not_stored() -> None:
    result = parse(note="hello", Department="x")
    assert result.parsed is not None
    assert "note" not in result.parsed.fields


def test_idn_04_the_known_columns_are_listed() -> None:
    assert set(PERMISSION_COLUMNS) == {
        "source",
        "external_id",
        "permission",
        "scope",
        "granted_at",
        "last_used",
    }
