"""Reading an uploaded file safely: decoding, then CSV or JSON records (FND-09).

Nothing here executes or decompresses anything. Compressed and binary files are refused (so there
is no decompression bomb to defend against), limits on rows, columns and nesting keep memory
bounded, and every file-level problem is an InvalidFileError with a stable `reason`.
"""

import csv
import io
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from trustgrid.core.errors import InvalidFileError, UnsupportedMediaTypeError

REQUIRED_COLUMNS = ("source", "external_id", "name")
KNOWN_COLUMNS = frozenset(
    {*REQUIRED_COLUMNS, "identity_class", "enabled", "last_login", "account_created", "owner"}
)
_HEADER_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_. -]{0,63}$")
_BINARY_SIGNATURES: tuple[bytes, ...] = (
    b"\x1f\x8b",  # gzip
    b"PK\x03\x04",  # zip and office files
    b"PK\x05\x06",
    b"7z\xbc\xaf\x27\x1c",
    b"\xfd7zXZ\x00",
    b"%PDF",
    b"\x7fELF",
)
_UTF32_BOMS = (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")


@dataclass(frozen=True)
class FileLimits:
    max_rows: int
    max_columns: int
    max_cell_chars: int


def decode_upload(data: bytes) -> str:
    """Bytes to text. Accepts UTF-8 (with or without BOM) and UTF-16 with a BOM; nothing else."""
    if not data:
        raise InvalidFileError("empty_file", "The file is empty")
    if data.startswith(_BINARY_SIGNATURES):
        raise UnsupportedMediaTypeError(
            "Compressed and binary files are not accepted; send plain CSV or JSON"
        )
    if data.startswith(_UTF32_BOMS):
        raise InvalidFileError("unsupported_encoding", "The file must be UTF-8 or UTF-16")
    try:
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = data.decode("utf-16")
        else:
            text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InvalidFileError("unsupported_encoding", "The file must be UTF-8 or UTF-16") from None
    if "\x00" in text:
        raise InvalidFileError("null_byte", "The file contains null bytes")
    return text


def _check_header(
    columns: list[str],
    limits: FileLimits,
    required: tuple[str, ...],
    lowercase_known: bool,
    known: frozenset[str],
) -> list[str]:
    if len(columns) > limits.max_columns:
        raise InvalidFileError(
            "too_many_columns", f"The file has more than {limits.max_columns} columns"
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for position, raw in enumerate(columns, start=1):
        name = raw.strip()
        if not _HEADER_NAME.match(name):
            raise InvalidFileError(
                "invalid_header", f"Column {position} has an invalid name", column=position
            )
        if lowercase_known and name.lower() in known:
            name = name.lower()
        if name.lower() in seen:
            raise InvalidFileError("duplicate_columns", "Two columns have the same name")
        seen.add(name.lower())
        cleaned.append(name)
    present = {name.lower() for name in cleaned}
    missing = [c for c in required if c.lower() not in present]
    if missing:
        raise InvalidFileError(
            "missing_columns",
            "Required columns are missing: " + ", ".join(missing),
            columns=missing,
        )
    return cleaned


def _csv_error(error: csv.Error, row: int) -> InvalidFileError:
    if "field larger than field limit" in str(error):
        return InvalidFileError("cell_too_large", "A cell is larger than the allowed size", row=row)
    return InvalidFileError("malformed_csv", "The CSV file is malformed", row=row)


def _reject_if_too_many_rows(text: str, limits: FileLimits) -> None:
    """A quick pass that counts rows, so an oversized file is refused before any row is checked."""
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    count = 0
    try:
        for cells in reader:
            if cells:
                count += 1
                if count > limits.max_rows + 1:  # the first non-blank row is the header
                    raise InvalidFileError(
                        "too_many_rows", f"The file has more than {limits.max_rows} rows"
                    )
    except csv.Error:
        return  # the main pass reports it with a row number


def read_csv(
    text: str,
    limits: FileLimits,
    required: tuple[str, ...] = REQUIRED_COLUMNS,
    *,
    lowercase_known: bool = True,
    known: frozenset[str] = KNOWN_COLUMNS,
) -> tuple[list[str], Iterator[tuple[int, dict[str, str] | None]]]:
    """Return (columns, records). The header is validated now; rows are read lazily.

    Rows are numbered like a spreadsheet (the header is row 1, a blank line counts as a row). A
    record is None when its number of cells does not match the header.
    """
    _reject_if_too_many_rows(text, limits)
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    header: list[str] | None = None
    header_row = 0
    try:
        for cells in reader:
            header_row += 1
            if cells:
                header = cells
                break
    except csv.Error as error:
        raise _csv_error(error, header_row + 1) from None
    if header is None:
        raise InvalidFileError("no_data_rows", "The file has no data rows")
    columns = _check_header(header, limits, required, lowercase_known, known)

    def records() -> Iterator[tuple[int, dict[str, str] | None]]:
        row_number = header_row
        count = 0
        while True:
            try:
                cells = next(reader)
            except StopIteration:
                break
            except csv.Error as error:
                raise _csv_error(error, row_number + 1) from None
            row_number += 1
            if not cells:
                continue
            count += 1
            if count > limits.max_rows:
                raise InvalidFileError(
                    "too_many_rows", f"The file has more than {limits.max_rows} rows"
                )
            yield (
                row_number,
                dict(zip(columns, cells, strict=True)) if len(cells) == len(columns) else None,
            )
        if count == 0:
            raise InvalidFileError("no_data_rows", "The file has no data rows")

    return columns, records()


MAX_JSON_DEPTH = 8  # the array, an object, and up to four levels inside a value, with room to spare


def _nesting_depth(document: object) -> int:
    """How deeply lists and objects are nested, counted without recursion."""
    deepest = 0
    pending: list[tuple[object, int]] = [(document, 1)]
    while pending:
        value, depth = pending.pop()
        if isinstance(value, (list, dict)):
            deepest = max(deepest, depth)
            children = value.values() if isinstance(value, dict) else value
            pending.extend(
                (child, depth + 1) for child in children if isinstance(child, (list, dict))
            )
    return deepest


def read_json(
    text: str, limits: FileLimits, unwrap_key: str | None = None
) -> Iterator[tuple[int, dict[str, Any] | None]]:
    """Yield (position, object). An item that is not an object is yielded as None."""

    def reject_constant(_name: str) -> None:
        raise ValueError("NaN and Infinity are not valid JSON")

    try:
        document = json.loads(text, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise InvalidFileError("malformed_json", "The JSON file is malformed") from None
    if _nesting_depth(document) > MAX_JSON_DEPTH:
        raise InvalidFileError("too_deeply_nested", "The JSON file is nested too deeply")
    if unwrap_key and isinstance(document, dict) and unwrap_key in document:
        document = document[unwrap_key]  # for example Microsoft Graph's {"value": [...]}
    if not isinstance(document, list):
        raise InvalidFileError("invalid_structure", "The JSON file must be an array of objects")
    if not document:
        raise InvalidFileError("no_data_rows", "The file has no data rows")
    if len(document) > limits.max_rows:
        raise InvalidFileError("too_many_rows", f"The file has more than {limits.max_rows} rows")
    return (
        (position, item if isinstance(item, dict) else None)
        for position, item in enumerate(document, 1)
    )
