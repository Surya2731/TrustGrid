"""The parsers by name, and the one entry point (TEL-01)."""

from trustgrid.ingest.logs.base import DEFAULT_MAX_RECORDS, LogParser, ParseResult
from trustgrid.ingest.logs.cloud import CloudTrailParser
from trustgrid.ingest.logs.endpoint import SysmonParser
from trustgrid.ingest.logs.generic import TrustgridJsonParser
from trustgrid.ingest.logs.hypervisor import VCenterParser
from trustgrid.ingest.logs.idp import (
    EntraAuditParser,
    EntraSignInParser,
    GoogleWorkspaceParser,
    OktaParser,
)
from trustgrid.ingest.logs.proxy import SquidParser
from trustgrid.ingest.logs.saas import GitHubAuditParser

_ALL: tuple[LogParser, ...] = (
    OktaParser(),
    EntraSignInParser(),
    EntraAuditParser(),
    GoogleWorkspaceParser(),
    CloudTrailParser(),
    GitHubAuditParser(),
    SysmonParser(),
    SquidParser(),
    VCenterParser(),
    TrustgridJsonParser(),
)
PARSERS: dict[str, LogParser] = {parser.name: parser for parser in _ALL}


class UnknownParserError(ValueError):
    """No parser has this name."""


def get_parser(name: str) -> LogParser:
    try:
        return PARSERS[name]
    except KeyError:
        raise UnknownParserError(f"No log parser named {name!r}") from None


def parse_logs(name: str, data: bytes, *, max_records: int = DEFAULT_MAX_RECORDS) -> ParseResult:
    return get_parser(name).parse(data, max_records=max_records)
