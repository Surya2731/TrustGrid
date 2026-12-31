"""FND-09: reading, decoding and validating uploaded files (unit level, no HTTP)."""

import json
from datetime import UTC, datetime

import pytest

from trustgrid.core.errors import InvalidFileError, UnsupportedMediaTypeError
from trustgrid.ingest.files import FileLimits, decode_upload, read_csv, read_json
from trustgrid.ingest.identities import parse_identity
from trustgrid.ingest.sanitize import neutralize
from trustgrid.schemas.identity import IdentityClass

LIMITS = FileLimits(max_rows=50, max_columns=10, max_cell_chars=100)
HEADER = "source,external_id,name"


def reason(error: pytest.ExceptionInfo[InvalidFileError]) -> str:
    return str(error.value.details["reason"])  # type: ignore[index]


# neutralize -------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "value", ["=1+1", "+cmd|' /C calc'!A0", "-1+2", "@SUM(A1)", "=HYPERLINK(1)"]
)
def test_fnd_09_formula_cells_are_neutralized(value: str) -> None:
    result, changed = neutralize(value)
    assert result == "'" + value
    assert changed


@pytest.mark.parametrize("value", ["\t=1+1", "\r=1+1"])
def test_fnd_09_leading_control_characters_do_not_hide_a_formula(value: str) -> None:
    result, changed = neutralize(value)
    assert changed
    assert result.startswith("'")


@pytest.mark.parametrize(
    "value", ["alice", "a=b", "", "  spaced  ", "-5", "+5", "3.14", "-0.5", "x-y"]
)
def test_fnd_09_ordinary_text_and_plain_numbers_are_left_alone(value: str) -> None:
    result, changed = neutralize(value)
    assert result == value
    assert not changed


# decoding ---------------------------------------------------------------------------------------
def test_fnd_09_decodes_utf8_with_and_without_bom() -> None:
    assert decode_upload("név,x".encode()) == "név,x"
    assert decode_upload(b"\xef\xbb\xbfa,b") == "a,b"


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_fnd_09_decodes_utf16_with_bom(encoding: str) -> None:
    data = (b"\xff\xfe" if encoding.endswith("le") else b"\xfe\xff") + "a,b\nç,ü".encode(encoding)
    assert decode_upload(data) == "a,b\nç,ü"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"", "empty_file"),
        (b"a,b\n\xff\xfe\xfa,c", "unsupported_encoding"),
        (b"a,b\nx\x00y,c", "null_byte"),
        (b"\xff\xfe\x00\x00a\x00\x00\x00", "unsupported_encoding"),  # UTF-32
    ],
)
def test_fnd_09_rejects_unreadable_files(data: bytes, expected: str) -> None:
    with pytest.raises(InvalidFileError) as caught:
        decode_upload(data)
    assert reason(caught) == expected


@pytest.mark.parametrize(
    "data",
    [
        b"\x1f\x8b\x08\x00rest",
        b"PK\x03\x04rest",
        b"7z\xbc\xaf\x27\x1c",
        b"\xfd7zXZ\x00",
        b"%PDF-1.7",
        b"\x7fELF",
    ],
)
def test_fnd_09_compressed_and_binary_files_are_not_accepted(data: bytes) -> None:
    with pytest.raises(UnsupportedMediaTypeError):
        decode_upload(data)


# CSV --------------------------------------------------------------------------------------------
def test_fnd_09_csv_rows_are_numbered_like_a_spreadsheet() -> None:
    columns, records = read_csv(f"{HEADER}\nidp,1,A\n\nidp,2,B\n", LIMITS)
    assert columns == ["source", "external_id", "name"]
    rows = [(number, record) for number, record in records]
    assert [n for n, _ in rows] == [2, 4]  # header is row 1; the blank line is row 3
    assert rows[1][1]["name"] == "B"


def test_fnd_09_csv_headers_are_trimmed_and_known_ones_lowercased() -> None:
    columns, _ = read_csv(" Source , EXTERNAL_ID ,Name,Department\nidp,1,A,Sales\n", LIMITS)
    assert columns == ["source", "external_id", "name", "Department"]


def test_fnd_09_csv_quoted_commas_quotes_and_newlines() -> None:
    _, records = read_csv(f'{HEADER}\nidp,1,"Smith, ""Al""\nJr"\n', LIMITS)
    assert next(iter(records))[1]["name"] == 'Smith, "Al"\nJr'


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (HEADER + "\n", "no_data_rows"),
        (HEADER, "no_data_rows"),
        ("\n\n", "no_data_rows"),
        ("source,external_id\nidp,1\n", "missing_columns"),
        ("source,source,external_id,name\nidp,idp,1,A\n", "duplicate_columns"),
        ("source,Source,external_id,name\nidp,idp,1,A\n", "duplicate_columns"),
        (HEADER + ",\nidp,1,A,x\n", "invalid_header"),
        (HEADER + ",=cmd\nidp,1,A,x\n", "invalid_header"),
        (HEADER + ",a;b\nidp,1,A,x\n", "invalid_header"),
        (HEADER + "," + "c" * 80 + "\nidp,1,A,x\n", "invalid_header"),
        (
            HEADER + "," + ",".join(f"c{i}" for i in range(10)) + "\nidp,1,A" + ",x" * 10 + "\n",
            "too_many_columns",
        ),
        (HEADER + '\nidp,1,"unterminated\n', "malformed_csv"),
        (HEADER + '\nidp,1,"A"B\n', "malformed_csv"),
        (HEADER + "\n" + "idp,1,A\n" * 51, "too_many_rows"),
    ],
)
def test_fnd_09_csv_file_level_problems_reject_the_file(text: str, expected: str) -> None:
    def read_everything() -> list[object]:
        _, records = read_csv(text, LIMITS)
        return list(records)

    with pytest.raises(InvalidFileError) as caught:
        read_everything()
    assert reason(caught) == expected


def test_fnd_09_csv_missing_columns_are_listed() -> None:
    with pytest.raises(InvalidFileError) as caught:
        read_csv("source\nidp\n", LIMITS)
    assert caught.value.details["columns"] == ["external_id", "name"]  # type: ignore[index]


def test_fnd_09_csv_ragged_rows_are_reported_per_row_not_fatal() -> None:
    _, records = read_csv(f"{HEADER}\nidp,1\nidp,2,B,extra\nidp,3,C\n", LIMITS)
    rows = list(records)
    assert rows[0][1] is None  # None marks a row with the wrong cell count
    assert rows[1][1] is None
    assert rows[2][1] == {"source": "idp", "external_id": "3", "name": "C"}


# JSON -------------------------------------------------------------------------------------------
def test_fnd_09_json_array_of_objects() -> None:
    records = list(
        read_json(json.dumps([{"source": "idp", "external_id": "1", "name": "A"}]), LIMITS)
    )
    assert records == [(1, {"source": "idp", "external_id": "1", "name": "A"})]


def test_fnd_09_json_non_object_items_are_marked_per_row() -> None:
    records = list(read_json('[{"a": 1}, 5, "x", null, [1]]', LIMITS))
    assert [row for row, _ in records] == [1, 2, 3, 4, 5]
    assert [record is None for _, record in records] == [False, True, True, True, True]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", "malformed_json"),
        ("{not json", "malformed_json"),
        ("[" * 5000 + "]" * 5000, "too_deeply_nested"),
        ("[" * 100_000 + "]" * 100_000, "malformed_json"),
        ('[{"a": ' + "[" * 20 + "]" * 20 + "}]", "too_deeply_nested"),
        ("[NaN]", "malformed_json"),
        ('[{"a": Infinity}]', "malformed_json"),
        ('{"identities": []}', "invalid_structure"),
        ("5", "invalid_structure"),
        ('"text"', "invalid_structure"),
        ("[]", "no_data_rows"),
        (json.dumps([{"a": 1}] * 51), "too_many_rows"),
    ],
)
def test_fnd_09_json_file_level_problems_reject_the_file(text: str, expected: str) -> None:
    with pytest.raises(InvalidFileError) as caught:
        list(read_json(text, LIMITS))
    assert reason(caught) == expected


# identity rows ----------------------------------------------------------------------------------
def good(**changes: object) -> dict[str, object]:
    return {"source": "idp", "external_id": "u-1", "name": "Alice", **changes}


def test_fnd_09_minimal_valid_row() -> None:
    result = parse_identity(2, good(), LIMITS)
    assert not result.errors
    assert result.parsed is not None
    assert result.parsed.fields == {"source": "idp", "external_id": "u-1", "name": "Alice"}
    assert result.parsed.extras is None


def test_fnd_09_all_known_fields_are_typed() -> None:
    row = good(
        identity_class="Machine",
        enabled="No",
        last_login="2026-03-02T10:00:00Z",
        owner="it-ops",
    )
    parsed = parse_identity(2, row, LIMITS).parsed
    assert parsed is not None
    assert parsed.fields["identity_class"] is IdentityClass.MACHINE
    assert parsed.fields["enabled"] is False
    assert parsed.fields["last_login"] == datetime(2026, 3, 2, 10, 0, tzinfo=UTC)
    assert parsed.fields["owner"] == "it-ops"


def test_fnd_09_empty_optional_cells_mean_cleared() -> None:
    parsed = parse_identity(
        2, good(identity_class="", owner="", last_login="", enabled=""), LIMITS
    ).parsed
    assert parsed is not None
    assert parsed.fields["identity_class"] is None
    assert parsed.fields["owner"] is None
    assert parsed.fields["last_login"] is None
    assert parsed.fields["enabled"] is True


def test_fnd_09_unknown_columns_become_attributes() -> None:
    parsed = parse_identity(2, good(department="Sales", level=3), LIMITS).parsed
    assert parsed is not None
    assert parsed.extras == {"department": "Sales", "level": 3}


@pytest.mark.parametrize("value", ["true", "TRUE", "1", "yes", "Y"])
def test_fnd_09_true_spellings(value: str) -> None:
    parsed = parse_identity(2, good(enabled=value), LIMITS).parsed
    assert parsed is not None
    assert parsed.fields["enabled"] is True


@pytest.mark.parametrize(
    ("row", "field", "code"),
    [
        (good(source=""), "source", "missing_field"),
        (good(external_id="   "), "external_id", "missing_field"),
        ({"source": "idp", "external_id": "1"}, "name", "missing_field"),
        (good(source=None), "source", "missing_field"),
        (good(source="s" * 65), "source", "too_long"),
        (good(name="n" * 101), "name", "too_long"),
        (good(identity_class="robot"), "identity_class", "invalid_value"),
        (good(enabled="maybe"), "enabled", "invalid_value"),
        (good(enabled=5), "enabled", "invalid_value"),
        (good(last_login="yesterday"), "last_login", "invalid_date"),
        (good(last_login="2026-03-02T10:00:00"), "last_login", "invalid_date"),  # no timezone
        (good(last_login="2026-03-02"), "last_login", "invalid_date"),
        (good(last_login=1700000000), "last_login", "invalid_date"),
        (good(name="Al\x00ice"), "name", "control_character"),
        (good(name="Al\nice"), "name", "control_character"),
        (good(name="Al\x1bice"), "name", "control_character"),
        (good(name="Al\u202eice"), "name", "control_character"),  # bidi override spoofing
        (good(name="Al\u2066ice"), "name", "control_character"),
        (good(department="d" * 101), "department", "too_long"),
        (good(department={"a": {"b": {"c": {"d": {"e": 1}}}}}), "department", "invalid_value"),
        (good(department=["x"] * 200), "department", "too_long"),
    ],
)
def test_fnd_09_bad_rows_name_the_field_and_the_reason(
    row: dict[str, object], field: str, code: str
) -> None:
    result = parse_identity(7, row, LIMITS)
    assert result.parsed is None
    assert [(e.row, e.field, e.code) for e in result.errors] == [(7, field, code)]


def test_fnd_09_all_problems_in_one_row_are_listed() -> None:
    result = parse_identity(
        3, {"source": "", "external_id": "1", "name": "A", "enabled": "x"}, LIMITS
    )
    assert {(e.field, e.code) for e in result.errors} == {
        ("source", "missing_field"),
        ("enabled", "invalid_value"),
    }


def test_fnd_09_error_messages_never_contain_the_submitted_value() -> None:
    secret = "TOPSECRET-marker-123"
    rows = [
        good(identity_class=secret),
        good(enabled=secret),
        good(last_login=secret),
        good(name=secret + "\x00"),
        good(source=secret * 20),
    ]
    for row in rows:
        for error in parse_identity(2, row, LIMITS).errors:
            assert secret not in error.message
            assert secret not in (error.field or "")


def test_fnd_09_formula_cells_in_any_text_field_are_neutralized_and_counted() -> None:
    parsed = parse_identity(
        2, good(name="=cmd()", owner="@boss", department="+1 555", note="plain"), LIMITS
    ).parsed
    assert parsed is not None
    assert parsed.fields["name"] == "'=cmd()"
    assert parsed.fields["owner"] == "'@boss"
    assert parsed.extras == {"department": "'+1 555", "note": "plain"}
    assert parsed.neutralized == 3


def test_fnd_09_unicode_names_survive() -> None:
    parsed = parse_identity(2, good(name="محمد 李雷 😀"), LIMITS).parsed
    assert parsed is not None
    assert parsed.fields["name"] == "محمد 李雷 😀"


def test_fnd_09_surrounding_whitespace_is_trimmed() -> None:
    parsed = parse_identity(2, good(name="  Alice  ", source=" idp "), LIMITS).parsed
    assert parsed is not None
    assert parsed.fields["name"] == "Alice"
    assert parsed.fields["source"] == "idp"


def test_fnd_09_a_huge_cell_is_reported_as_too_large_not_malformed() -> None:
    text = HEADER + '\nidp,1,"' + "A" * 200_000 + '"\n'
    with pytest.raises(InvalidFileError) as caught:
        list(read_csv(text, LIMITS)[1])
    assert reason(caught) == "cell_too_large"


def test_fnd_09_too_many_rows_is_decided_before_any_row_is_processed() -> None:
    text = HEADER + "\n" + "idp,1,A\n" * 51
    with pytest.raises(InvalidFileError) as caught:
        read_csv(text, LIMITS)  # raises on the call itself, not while iterating
    assert reason(caught) == "too_many_rows"


def test_fnd_09_blank_lines_do_not_count_towards_the_row_limit() -> None:
    text = HEADER + "\n" + "idp,1,A\n\n" * 50
    _, records = read_csv(text, LIMITS)
    assert len(list(records)) == 50
