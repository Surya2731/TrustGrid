"""What every log parser returns, and the helpers they share (TEL-01). Pure code.

A parser never raises on bad input. A line or record it cannot read is counted as a parse error
with a reason code and its position, and the rest of the file is still processed. Error messages
never repeat the content of the line, so a hostile log cannot write into our own logs or reports.

Values are kept as the source wrote them, except that:
  * `outcome` is "success", "failure" or None. None means the source does not say; it is never
    guessed. Each parser maps its own words (Okta SUCCESS, CloudTrail errorCode, HTTP status).
  * a timestamp is left as the source gave it (text or number); TEL-02 turns it into UTC.
"""

import json
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from ipaddress import ip_address
from typing import Any, Literal, Protocol

from trustgrid.schemas.event import SourceType

Outcome = Literal["success", "failure"]
MAX_TEXT = 2048  # no single extracted value is longer than this
DEFAULT_MAX_RECORDS = 1_000_000


@dataclass(frozen=True)
class ParsedRecord:
    line: int  # 1-based: the line of a text or NDJSON file, or the position in a JSON list
    source_type: str
    timestamp: str | int | float
    action: str  # the vendor's own name for it (eventType, eventName, ...)
    actor_id: str | None = None
    actor_name: str | None = None
    actor_kind: str | None = None  # the vendor's word for what kind of actor (User, AWSService)
    target_type: str | None = None
    target_id: str | None = None
    outcome: Outcome | None = None
    src_ip: str | None = None
    session_id: str | None = None
    device_id: str | None = None
    country: str | None = None
    city: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] | str | None = None


@dataclass(frozen=True)
class ParseError:
    line: int
    reason: str  # a short code: not_json, not_an_object, missing_field, bad_line, ...
    field: str | None = None  # the name of the missing or unreadable field, if one


@dataclass
class ParseResult:
    parser: str
    records: list[ParsedRecord] = field(default_factory=list)
    errors: list[ParseError] = field(default_factory=list)
    truncated: bool = False  # stopped at the record limit

    @property
    def total(self) -> int:
        return len(self.records) + len(self.errors)


class LogParser(Protocol):
    name: str
    source_type: SourceType
    description: str

    def parse(self, data: bytes, *, max_records: int = DEFAULT_MAX_RECORDS) -> ParseResult: ...


def decode(data: bytes) -> str:
    """Text from bytes: UTF-8 (a byte-order mark is dropped); bad bytes become U+FFFD."""
    return data.decode("utf-8-sig", errors="replace")


@lru_cache(maxsize=512)
def _steps(path: str) -> tuple[str, ...]:
    return tuple(path.split("."))


def dig(obj: Any, path: str) -> Any:
    """`dig(x, "a.b.c")` is x["a"]["b"]["c"], or None if any step is missing or not a mapping."""
    for part in _steps(path):
        if type(obj) is not dict and not isinstance(
            obj, Mapping
        ):  # dict first: it is the usual case
            return None
        obj = obj.get(part)
    return obj


def text(value: Any) -> str | None:
    """A trimmed, length-limited string from a string or a number; None for anything else (a bool,
    a list, a blank)."""
    if type(value) is str:  # the usual case, without the slower checks below
        cleaned = value.strip()
        return cleaned[:MAX_TEXT] if cleaned else None
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned[:MAX_TEXT] if cleaned else None
    return None


def first(*values: Any) -> str | None:
    for value in values:
        found = text(value)
        if found is not None:
            return found
    return None


@lru_cache(maxsize=4096)  # addresses repeat a lot; a hostile file cannot grow this past 4096
def _address(found: str) -> str | None:
    try:
        return str(ip_address(found))
    except ValueError:
        return None


def ip(value: Any) -> str | None:
    """The address if the value is a valid IPv4 or IPv6 address, else None (a service name such as
    "ec2.amazonaws.com", or junk)."""
    found = text(value)
    return None if found is None else _address(found)


def stamp(value: Any) -> str | int | float | None:
    """A timestamp as given: a non-blank string or a real number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return value
    return text(value)


def clean(attributes: Mapping[str, Any]) -> dict[str, Any]:
    """Attributes without the empty ones; strings are length-limited."""
    out: dict[str, Any] = {}
    for key, value in attributes.items():
        if value is None or value == "" or value == [] or value == {}:
            continue
        out[key] = value[:MAX_TEXT] if isinstance(value, str) else value
    return out


def json_items(content: str, wrappers: Sequence[str] = ()) -> Iterator[tuple[int, Any, str | None]]:
    """Yield (position, object, error) for each record of a JSON file.

    The file may be a JSON list, an object that holds the list under one of `wrappers` (CloudTrail
    "Records", Graph "value", Google "items"), one object, or one JSON object per line. A line that
    is not JSON gives (position, None, "not_json"); an item that is not an object gives
    (position, None, "not_an_object")."""
    stripped = content.strip()
    if not stripped:
        return
    if stripped[0] in "[{":
        try:
            document = json.loads(stripped)
        except (ValueError, RecursionError):
            document = None
        else:
            items = _unwrap(document, wrappers)
            if items is not None:
                for n, item in enumerate(items, 1):
                    if isinstance(item, dict):
                        yield n, item, None
                    else:
                        yield n, None, "not_an_object"
                return
    for n, line in enumerate(content.splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            yield n, None, "not_json"
            continue
        if isinstance(item, dict):
            yield n, item, None
        else:
            yield n, None, "not_an_object"


def _unwrap(document: Any, wrappers: Sequence[str]) -> list[Any] | None:
    if isinstance(document, list):
        return document
    if isinstance(document, dict):
        for key in wrappers:
            inner = document.get(key)
            if isinstance(inner, list):
                return inner
        if document.keys() & {*wrappers}:
            return []  # a wrapper that holds no list: nothing to read
        return [document]  # one record
    return None


class MissingFieldError(Exception):
    """A record has no value for a field the parser cannot do without."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


def required(value: Any, name: str) -> Any:
    if value is None or (isinstance(value, str) and not value.strip()):
        raise MissingFieldError(name)
    return value


class JsonLogParser:
    """A parser for a JSON export: subclasses say how to read one record.

    `extract` returns the parsed records of one JSON object (usually one; Google Workspace puts
    several events in one activity) or raises MissingFieldError. Nothing else can escape: an
    object of an unexpected shape becomes a parse error, never an exception."""

    name = ""
    source_type = SourceType.IDP
    description = ""
    wrappers: tuple[str, ...] = ()

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        raise NotImplementedError

    def parse(self, data: bytes, *, max_records: int = DEFAULT_MAX_RECORDS) -> ParseResult:
        result = ParseResult(parser=self.name)
        for line, item, problem in json_items(decode(data), self.wrappers):
            if result.total >= max_records:
                result.truncated = True
                break
            if item is None:
                result.errors.append(ParseError(line, problem or "not_json"))
                continue
            try:
                found = self.extract(item, line)
            except MissingFieldError as error:
                result.errors.append(ParseError(line, "missing_field", error.name))
            except Exception:  # noqa: BLE001 - hostile input must never raise out of a parser
                result.errors.append(ParseError(line, "unreadable"))
            else:
                result.records.extend(found)
        return result
