"""IDN-12: rows of an HR roster file."""

from datetime import UTC, datetime
from typing import Any

import pytest

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.hr import HR_COLUMNS, HR_REQUIRED, parse_hr

LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=1000)


def parse(**columns: Any):  # noqa: ANN201
    row = {"employee_id": "E-100", "name": "Ana Schmidt", "email": "Ana@Example.test", **columns}
    return parse_hr(2, row, LIMITS)


def test_idn_12_a_minimal_row_gives_the_person_and_a_way_to_match_them() -> None:
    parsed = parse().parsed
    assert parsed is not None
    assert parsed.fields == {
        "employee_id": "E-100",
        "name": "Ana Schmidt",
        "email": "ana@example.test",  # lower case: that is how it is matched
    }


def test_idn_12_the_known_columns_are_listed_and_hold_no_pay_or_health_data() -> None:
    assert set(HR_COLUMNS) == {
        "employee_id", "name", "email", "login", "status", "start_date", "end_date", "department",
    }  # fmt: skip
    assert set(HR_REQUIRED) == {"employee_id", "name"}


@pytest.mark.parametrize("column", ["employee_id", "name"])
def test_idn_12_the_person_needs_an_id_and_a_name(column: str) -> None:
    assert [(e.field, e.code) for e in parse(**{column: ""}).errors] == [(column, "missing_field")]


def test_idn_12_an_email_or_a_login_is_needed_or_the_person_could_never_be_matched() -> None:
    no_key = parse(email="", login="")
    assert [(e.field, e.code) for e in no_key.errors] == [(None, "no_match_key")]
    assert parse(email="", login="aschmidt").parsed is not None
    assert parse(email="", login="aschmidt").parsed.fields["login"] == "aschmidt"  # type: ignore[union-attr]


def test_idn_12_status_is_one_of_three_words_in_any_case() -> None:
    for word in ("active", "ON_LEAVE", " Terminated "):
        assert parse(status=word).parsed is not None, word
    assert parse(status="ON_LEAVE").parsed.fields["status"] == "on_leave"  # type: ignore[union-attr]
    bad = parse(status="vanished")
    assert [(e.field, e.code) for e in bad.errors] == [("status", "invalid_value")]
    assert "vanished" not in bad.errors[0].message


def test_idn_12_a_date_without_a_time_is_the_whole_day() -> None:
    parsed = parse(start_date="2020-03-02", end_date="2026-11-01").parsed
    assert parsed is not None
    assert parsed.fields["start_date"] == datetime(2020, 3, 2, 0, 0, tzinfo=UTC)
    # The last day of employment is still a working day, so the person has left only after it.
    assert parsed.fields["end_date"] == datetime(2026, 11, 1, 23, 59, 59, tzinfo=UTC)


def test_idn_12_a_date_with_a_time_and_a_zone_is_taken_as_given() -> None:
    parsed = parse(end_date="2026-11-01T17:30:00+02:00").parsed
    assert parsed is not None
    assert parsed.fields["end_date"] == datetime(2026, 11, 1, 15, 30, tzinfo=UTC)


@pytest.mark.parametrize("bad", ["01/11/2026", "yesterday", "2026-13-40", "2026-11-01T10:00:00"])
def test_idn_12_other_date_forms_are_refused_not_guessed(bad: str) -> None:
    result = parse(end_date=bad)
    assert [(e.field, e.code) for e in result.errors] == [("end_date", "invalid_date")]
    assert bad not in result.errors[0].message


def test_idn_12_a_blank_date_clears_it_and_an_absent_column_leaves_it_alone() -> None:
    assert parse(end_date="").parsed.fields["end_date"] is None  # type: ignore[union-attr]
    assert "end_date" not in parse().parsed.fields  # type: ignore[union-attr]


def test_idn_12_text_is_trimmed_checked_and_defused_like_every_other_file() -> None:
    assert parse(name="  Ana  ").parsed.fields["name"] == "Ana"  # type: ignore[union-attr]
    control = parse(name="Ana\x00")
    assert [(e.field, e.code) for e in control.errors] == [("name", "control_character")]
    long = parse(department="d" * 101)
    assert [(e.field, e.code) for e in long.errors] == [("department", "too_long")]
    formula = parse(name='=HYPERLINK("http://x")')
    assert formula.parsed is not None
    assert not formula.parsed.fields["name"].startswith("=")
    assert formula.parsed.neutralized == 1


def test_idn_12_columns_that_are_not_ours_are_ignored_never_stored() -> None:
    parsed = parse(salary="120000", home_address="1 Main St", diagnosis="x").parsed
    assert parsed is not None
    assert set(parsed.fields) <= set(HR_COLUMNS)
    assert "120000" not in repr(parsed)
