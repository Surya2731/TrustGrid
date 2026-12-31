"""Lists as CSV (UI-11). Pure code, apart from the temporary file.

A spreadsheet runs a cell that begins like a formula, and names in our lists come from logs and
imported files, so such a cell gets an apostrophe in front and is shown as text. Many spreadsheets
split a line at semicolons or tabs instead of commas, and quotes in the middle of a cell do not
stop them, so what begins like a formula after one of those gets an apostrophe as well.
"""

import csv
import io
import re
from collections.abc import Callable, Iterable, Sequence
from datetime import UTC, datetime
from typing import IO, Any

from trustgrid.reporting.files import new_file

# The wide forms are the same characters to some spreadsheets.
_FORMULA = frozenset("=+-@＝＋－＠")
_NEW_CELL = frozenset(";\t\r\n")  # for a program that does not split at commas
# What a program may skip before the first character: blanks, marks nobody sees, quotes.
_SKIPPED = re.compile(r'[\s;"\x00-\x1f\x7f\u200b-\u200f\u2060\ufeff]+')

Column = tuple[str, Callable[[Any], Any]]  # heading, and where the value is


def cell(value: Any) -> str:
    """One value as text that is safe to open."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, datetime):
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(value, list | tuple):
        value = "; ".join(str(v) for v in value)
    text = str(value).replace("\0", "")
    begins = _SKIPPED.match(text)
    first = begins.end() if begins else 0
    live = text[first : first + 1] in _FORMULA or text[:1] in ("\t", "\r", "\n")
    text = _SKIPPED.sub(_defused, text)
    return f"'{text}" if live else text


def _defused(skipped: re.Match[str]) -> str:
    """Called once for each run of such characters, so a long text takes no longer than it must."""
    after = skipped.string[skipped.end() : skipped.end() + 1]
    if after in _FORMULA and not _NEW_CELL.isdisjoint(skipped[0]):
        return f"{skipped[0]}'"
    return skipped[0]


def write_csv(columns: Sequence[Column], rows: Iterable[Any]) -> tuple[IO[bytes], int]:
    """The whole file, ready to be read, and how many rows are in it. It is finished before
    anything is sent: a problem half way is an error, never a file that is silently too short, and
    a slow reader does not keep the database busy."""
    file = new_file()
    try:
        # With a byte order mark: without it Excel takes the file for an older encoding, and every
        # name with an accent is wrong.
        text = io.TextIOWrapper(file, encoding="utf-8-sig", errors="replace", newline="")
        writer = csv.writer(text)
        writer.writerow([heading for heading, _ in columns])
        count = 0
        for row in rows:
            writer.writerow([cell(get(row)) for _, get in columns])
            count += 1
        text.flush()
        text.detach()
        file.seek(0)
    except BaseException:
        file.close()
        raise
    return file, count
