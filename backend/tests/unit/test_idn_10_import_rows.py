"""IDN-10: rows of an access-links file (group memberships, group roles, role permissions)."""

from typing import Any

import pytest

from trustgrid.ingest.files import FileLimits
from trustgrid.ingest.links import LINK_COLUMNS, LINK_REQUIRED, parse_link

LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=1000)


def parse(**columns: Any):  # noqa: ANN201
    row = {"kind": "member_of", "source": "okta", "from": "bob", "to": "Helpdesk", **columns}
    return parse_link(2, row, LIMITS)


def test_idn_10_an_identity_membership_row() -> None:
    parsed = parse().parsed
    assert parsed is not None
    assert parsed.fields == {
        "kind": "member_of",
        "from_type": "identity",
        "source": "okta",
        "from": "bob",
        "to": "Helpdesk",
    }


def test_idn_10_the_known_columns_are_listed() -> None:
    assert set(LINK_COLUMNS) == {"kind", "from_type", "source", "from", "to"}
    assert set(LINK_REQUIRED) == {"kind", "from", "to"}


def test_idn_10_the_kind_decides_what_the_row_is_from_when_it_is_not_said() -> None:
    group_role = parse(kind="has_role", **{"from": "Helpdesk", "to": "Ops", "source": ""}).parsed
    grant = parse(kind="grants", **{"from": "Ops", "to": "iam:PutRolePolicy", "source": ""}).parsed
    assert group_role is not None
    assert grant is not None
    assert group_role.fields["from_type"] == "group"
    assert grant.fields["from_type"] == "role"
    assert "source" not in group_role.fields  # only an identity is found by source


def test_idn_10_a_group_can_be_a_member_of_a_group() -> None:
    parsed = parse(from_type="group", **{"from": "Helpdesk", "to": "Staff", "source": ""}).parsed
    assert parsed is not None
    assert parsed.fields["from_type"] == "group"


@pytest.mark.parametrize(
    ("kind", "from_type"),
    [("has_role", "identity"), ("has_role", "role"), ("grants", "group"), ("grants", "identity"),
     ("member_of", "role")],
)  # fmt: skip
def test_idn_10_a_kind_that_does_not_fit_the_from_type_is_refused(
    kind: str, from_type: str
) -> None:
    result = parse(kind=kind, from_type=from_type)
    assert [(e.field, e.code) for e in result.errors] == [("from_type", "invalid_value")]


def test_idn_10_an_unknown_kind_is_refused_without_echoing_it() -> None:
    result = parse(kind="owns")
    assert [(e.field, e.code) for e in result.errors] == [("kind", "invalid_value")]
    assert "owns" not in result.errors[0].message


@pytest.mark.parametrize("column", ["kind", "from", "to"])
def test_idn_10_the_kind_and_both_ends_are_required(column: str) -> None:
    assert [(e.field, e.code) for e in parse(**{column: ""}).errors] == [(column, "missing_field")]


def test_idn_10_an_identity_needs_its_source() -> None:
    assert [(e.field, e.code) for e in parse(source="").errors] == [("source", "missing_field")]


def test_idn_10_kind_and_from_type_are_lower_cased_and_names_keep_their_case() -> None:
    parsed = parse(kind=" MEMBER_OF ", from_type="IDENTITY", to=" Helpdesk ").parsed
    assert parsed is not None
    assert parsed.fields["kind"] == "member_of"
    assert parsed.fields["from_type"] == "identity"
    assert parsed.fields["to"] == "Helpdesk"


def test_idn_10_text_is_checked_and_formulas_are_defused() -> None:
    assert [(e.field, e.code) for e in parse(to="a\x00b").errors] == [("to", "control_character")]
    assert [(e.field, e.code) for e in parse(to="g" * 300).errors] == [("to", "too_long")]
    formula = parse(to='=HYPERLINK("http://x")')
    assert formula.parsed is not None
    assert not formula.parsed.fields["to"].startswith("=")
    assert formula.parsed.neutralized == 1
