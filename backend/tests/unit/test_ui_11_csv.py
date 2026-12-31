"""UI-11: one cell, and one file, of a CSV export."""

import csv
import io
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

from trustgrid.reporting import files
from trustgrid.reporting.csv_file import cell, write_csv
from trustgrid.reporting.files import file_of, pieces


@pytest.mark.parametrize(
    "text",
    ["=1+1", "+1", "-1", "@SUM(A1)", "  =1", '"=1', "\u200b=1", "\ufeff=1", "\x01=1",
     "\u00a0=1", "＝1", "\0=1",
     "=cmd|' /C calc'!A0"],
)  # fmt: skip
def test_a_formula_becomes_text(text: str) -> None:
    assert cell(text) == "'" + text.replace("\0", "")
    assert cell([text, "x"]).startswith("'")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, ""), (True, "yes"), (False, "no"), (0, "0"), (-3, "-3"), (1.5, "1.5"), ("", ""),
        ("a=b", "a=b"), ("Zo\u00eb", "Zo\u00eb"), ([], ""), (["a", "b"], "a; b"),
        (datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC), "2026-01-02T03:04:05Z"),
        (datetime(2026, 1, 2, 3, 0, tzinfo=timezone(timedelta(hours=5.5))),
         "2026-01-01T21:30:00Z"),
    ],
)  # fmt: skip
def test_other_values_stay_what_they_are(value: Any, expected: str) -> None:
    assert cell(value) == expected


def test_separators_and_line_breaks_stay_inside_their_cell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(files, "IN_MEMORY", 10)  # so that it also goes through the disk
    rows = ['a,b;"c"', "two\r\nlines", "\ud800", "=1,2"]
    file, count = write_csv([("one", lambda r: r), ("two", lambda r: "x")], rows)
    text = b"".join(pieces(file)).decode("utf-8-sig")
    assert count == 4
    assert file.closed
    assert list(csv.reader(io.StringIO(text, newline=""))) == [
        ["one", "two"], ['a,b;"c"', "x"], ["two\r\nlines", "x"], ["?", "x"], ["'=1,2", "x"],
    ]  # fmt: skip


def test_an_empty_list_still_has_its_heading() -> None:
    file, count = write_csv([("one", str)], [])
    assert (b"".join(pieces(file)), count) == (b"\xef\xbb\xbfone\r\n", 0)


def test_an_error_half_way_is_passed_on() -> None:
    def rows() -> Iterator[int]:
        yield 1
        raise RuntimeError("gone")

    with pytest.raises(RuntimeError, match="gone"):
        write_csv([("one", str)], rows())


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("svc;=1+1;x", "svc;'=1+1;x"),
        ("svc\t=1+1\tx", "svc\t'=1+1\tx"),
        ("svc; \t +1", "svc; \t '+1"),
        ("svc\n@SUM(A1)", "svc\n'@SUM(A1)"),
        ('svc;=HYPERLINK("http://e.example";"open");-x',
         'svc;\'=HYPERLINK("http://e.example";"open");\'-x'),
        ('svc;"=1"', 'svc;"\'=1"'),
        ("svc;\u200b\uff1d1", "svc;\u200b'\uff1d1"),
        ("\t=1", "'\t'=1"), ("\r=1", "'\r'=1"), ("\n=1", "'\n'=1"), (";=1", "';'=1"),
        ("\tname", "'\tname"),
        ("a;b; c - d; e=f", "a;b; c - d; e=f"),
    ],
)  # fmt: skip
def test_a_formula_after_another_separator_becomes_text_too(text: str, expected: str) -> None:
    assert cell(text) == expected
    if "'" in expected:
        assert "'=" in cell(["a", "=1+1"])


@pytest.mark.parametrize("separator", [";", "\t", ","])
def test_no_cell_is_live_however_a_program_splits_the_line(separator: str) -> None:
    hostile = ["=1", ";=1", "a;=1", 'a;"=1"', "a\t=1", "a\n=1", 'a"\n;"=1,2', 'a,"b;=1', ";;-1"]
    file, _ = write_csv([("one", str), ("two", str)], hostile)
    text = b"".join(pieces(file)).decode("utf-8-sig")
    for row in csv.reader(io.StringIO(text, newline=""), delimiter=separator):
        for part in row:
            assert part.strip(' \t\r\n"')[:1] not in {"=", "+", "-", "@"}, (separator, row)


def test_a_long_hostile_text_takes_no_time() -> None:
    started = time.process_time()
    for text in (";" * 200_000, "\t " * 100_000, "a;" * 100_000, " " * 200_000 + "="):
        cell(text)
    assert time.process_time() - started < 2


def test_the_file_says_that_it_is_utf_8_so_that_excel_shows_every_letter() -> None:
    file, _ = write_csv([("one", str)], ["Zo\u00eb \u0141ukasz"])
    data = b"".join(pieces(file))
    assert data.startswith(b"\xef\xbb\xbfone")
    assert data.count(b"\xef\xbb\xbf") == 1
    assert "Zo\u00eb \u0141ukasz" in data.decode("utf-8-sig")


def test_a_long_file_waits_on_the_disk_and_not_in_memory() -> None:
    """Any number of them can wait for clients that read slowly."""
    short, long = file_of(b"x" * 1000), file_of(b"x" * (files.IN_MEMORY + 1))
    made, _ = write_csv([("one", str)], ["y" * 1000] * 2000)
    on_disk = [f._rolled for f in (short, long, made)]  # type: ignore[attr-defined]
    assert on_disk == [False, True, True]
    assert len(b"".join(pieces(long))) == files.IN_MEMORY + 1
    for f in (short, made):
        f.close()
