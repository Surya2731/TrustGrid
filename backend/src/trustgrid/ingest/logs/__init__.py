"""Log parsers (TEL-01): real vendor log formats into one parsed shape.

Each parser reads one kind of export and extracts what the vendor states: when, who, what, to what,
the outcome and where from. It does not decide what it means; TEL-02 maps the result to the common
event schema. See `parse_logs` and `PARSERS`.
"""

from trustgrid.ingest.logs.base import LogParser, ParsedRecord, ParseError, ParseResult
from trustgrid.ingest.logs.registry import PARSERS, get_parser, parse_logs

__all__ = [
    "PARSERS",
    "LogParser",
    "ParseError",
    "ParseResult",
    "ParsedRecord",
    "get_parser",
    "parse_logs",
]
