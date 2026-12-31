"""TRM-01: rows of an integrations file (apps, OAuth grants, API keys)."""

from datetime import UTC, datetime
from typing import Any

import pytest

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.integrations import (
    INTEGRATION_COLUMNS,
    INTEGRATION_REQUIRED,
    MAX_SCOPES,
    MAX_USERS,
    parse_integration,
)

LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=1000)


def parse(**columns: Any):  # noqa: ANN201
    row = {
        "source": "google",
        "external_id": "client-1",
        "vendor": "Zoom",
        "name": "Zoom Calendar",
        **columns,
    }
    return parse_integration(2, row, LIMITS)


def test_trm_01_a_minimal_row_is_the_four_required_fields() -> None:
    parsed = parse().parsed
    assert parsed is not None
    assert parsed.fields == {
        "source": "google",
        "external_id": "client-1",
        "vendor": "Zoom",
        "name": "Zoom Calendar",
    }


def test_trm_01_the_known_columns_are_listed() -> None:
    assert set(INTEGRATION_COLUMNS) == {
        "source", "external_id", "vendor", "name", "kind", "owner", "granted_by", "granted_at",
        "last_used", "enabled", "scopes", "used_scopes", "users", "can_create",
    }  # fmt: skip
    assert set(INTEGRATION_REQUIRED) == {"source", "external_id", "vendor", "name"}


@pytest.mark.parametrize("column", ["source", "external_id", "vendor", "name"])
def test_trm_01_the_four_required_fields_are_required(column: str) -> None:
    assert [(e.field, e.code) for e in parse(**{column: ""}).errors] == [(column, "missing_field")]


def test_trm_01_scopes_can_be_separated_by_spaces_commas_semicolons_or_lines() -> None:
    parsed = parse(scopes="User.Read, Mail.Send;Files.Read.All\nopenid  offline_access").parsed
    assert parsed is not None
    assert parsed.fields["scopes"] == [
        "User.Read", "Mail.Send", "Files.Read.All", "openid", "offline_access",
    ]  # fmt: skip


def test_trm_01_scopes_can_be_a_json_list_and_repeats_are_dropped() -> None:
    parsed = parse(scopes=["read", "write", "read", " write "]).parsed
    assert parsed is not None
    assert parsed.fields["scopes"] == ["read", "write"]


def test_trm_01_an_empty_scopes_cell_means_no_scopes_listed() -> None:
    assert parse(scopes="").parsed.fields["scopes"] == []  # type: ignore[union-attr]
    assert "scopes" not in parse().parsed.fields  # type: ignore[union-attr]


def test_trm_01_too_many_scopes_or_a_scope_that_is_too_long_is_refused() -> None:
    many = parse(scopes=[f"s{i}" for i in range(MAX_SCOPES + 1)])
    assert [(e.field, e.code) for e in many.errors] == [("scopes", "too_many")]
    long = parse(scopes=["x" * 300])
    assert [(e.field, e.code) for e in long.errors] == [("scopes", "too_long")]
    wrong = parse(scopes=[1, 2])
    assert [(e.field, e.code) for e in wrong.errors] == [("scopes", "invalid_value")]


def test_trm_01_kind_is_one_of_the_known_kinds_in_any_case() -> None:
    assert parse(kind=" OAuth_App ").parsed.fields["kind"] == "oauth_app"  # type: ignore[union-attr]
    for kind in ("api_key", "service_principal", "connector", "webhook", "other"):
        assert parse(kind=kind).parsed is not None, kind
    bad = parse(kind="plugin")
    assert [(e.field, e.code) for e in bad.errors] == [("kind", "invalid_value")]
    assert "plugin" not in bad.errors[0].message


def test_trm_01_last_used_has_three_meanings() -> None:
    used = parse(last_used="2026-03-01T10:00:00Z").parsed
    never = parse(last_used="").parsed
    unreported = parse().parsed
    assert used is not None
    assert never is not None
    assert unreported is not None
    assert used.fields["last_used"] == datetime(2026, 3, 1, 10, tzinfo=UTC)
    assert used.fields["usage_known"] is True
    assert never.fields["last_used"] is None
    assert never.fields["usage_known"] is True
    assert "usage_known" not in unreported.fields


def test_trm_01_dates_need_a_time_zone_and_enabled_is_a_true_or_false_word() -> None:
    bad = parse(granted_at="2026-03-01")
    assert [(e.field, e.code) for e in bad.errors] == [("granted_at", "invalid_date")]
    assert parse(enabled="No").parsed.fields["enabled"] is False  # type: ignore[union-attr]
    assert parse(enabled="").parsed.fields["enabled"] is True  # type: ignore[union-attr]
    assert [(e.field, e.code) for e in parse(enabled="maybe").errors] == [
        ("enabled", "invalid_value")
    ]


def test_trm_01_owner_and_granted_by_are_text_and_a_blank_means_none_recorded() -> None:
    parsed = parse(owner=" Ana@Example.test ", granted_by="admin@example.test").parsed
    assert parsed is not None
    assert parsed.fields["owner"] == "Ana@Example.test"
    assert parsed.fields["granted_by"] == "admin@example.test"
    assert parse(owner="").parsed.fields["owner"] is None  # type: ignore[union-attr]


def test_trm_01_a_secret_in_place_of_the_key_id_is_refused_and_not_echoed() -> None:
    result = parse(external_id="ghp_" + "a" * 36)
    assert [(e.field, e.code) for e in result.errors] == [("external_id", "looks_like_secret")]
    assert "ghp_" not in result.errors[0].message


def test_trm_01_text_is_checked_and_formulas_are_defused() -> None:
    assert [(e.field, e.code) for e in parse(name="a\x00b").errors] == [
        ("name", "control_character")
    ]
    assert [(e.field, e.code) for e in parse(vendor="v" * 300).errors] == [("vendor", "too_long")]
    formula = parse(name='=HYPERLINK("http://x")')
    assert formula.parsed is not None
    assert not formula.parsed.fields["name"].startswith("=")
    assert formula.parsed.neutralized == 1


def test_trm_01_columns_that_are_not_ours_are_ignored_never_stored() -> None:
    parsed = parse(client_secret="s3cr3t-value", notes="x").parsed
    assert parsed is not None
    assert set(parsed.fields) <= set(INTEGRATION_COLUMNS)
    assert "s3cr3t-value" not in repr(parsed)


def test_trm_04_used_scopes_has_three_meanings_like_last_used() -> None:
    seen = parse(used_scopes="Mail.Read openid").parsed
    none_seen = parse(used_scopes="").parsed
    unreported = parse().parsed
    assert seen is not None
    assert none_seen is not None
    assert unreported is not None
    assert seen.fields["used_scopes"] == ["Mail.Read", "openid"]
    assert none_seen.fields["used_scopes"] == []  # reported, and nothing was used
    assert "used_scopes" not in unreported.fields  # not reported


def test_trm_04_used_scopes_are_checked_like_scopes() -> None:
    assert [(e.field, e.code) for e in parse(used_scopes=["x" * 300]).errors] == [
        ("used_scopes", "too_long")
    ]
    assert [(e.field, e.code) for e in parse(used_scopes=[1]).errors] == [
        ("used_scopes", "invalid_value")
    ]


def test_trm_05_users_are_accounts_that_authorised_it_separated_like_scopes() -> None:
    parsed = parse(users="ana@x.test, bo@x.test;ana@x.test").parsed
    assert parsed is not None
    assert parsed.fields["users"] == ["ana@x.test", "bo@x.test"]
    assert parse(users="").parsed.fields["users"] == []  # type: ignore[union-attr]
    too_many = parse(users=[f"u{i}@x.test" for i in range(MAX_USERS + 1)])
    assert [(e.field, e.code) for e in too_many.errors] == [("users", "too_many")]


def test_trm_05_can_create_lists_the_integrations_this_one_can_create() -> None:
    parsed = parse(can_create="google:client-2 client-3").parsed
    assert parsed is not None
    assert parsed.fields["can_create"] == ["google:client-2", "client-3"]
    assert [(e.field, e.code) for e in parse(can_create=[7]).errors] == [
        ("can_create", "invalid_value")
    ]
