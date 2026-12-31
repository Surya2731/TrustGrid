"""Web proxy: the Squid native access.log (TEL-01).

    time elapsed client code/status bytes method URL user peerstatus/peerhost type

For example, one line:

    1766655600.123 150 10.0.0.5 TCP_MISS/200 1234 GET http://example.com/ - DIRECT/1.2.3.4 text/html

`bytes` is what the client received. Squid does not log what the client *sent* unless asked to, and
an upload can only be seen in that number. Add the request size as an eleventh field and it is read
as `bytes_sent`:

    logformat trustgrid %ts.%03tu %6tr %>a %Ss/%03>Hs %<st %rm %ru %un %Sh/%<a %mt %>st

A blank line or a line starting with # is skipped. Any other line that does not fit is a parse
error.
"""

import re
from urllib.parse import urlsplit

from trustgrid.ingest.logs.base import (
    DEFAULT_MAX_RECORDS,
    MAX_TEXT,
    Outcome,
    ParsedRecord,
    ParseError,
    ParseResult,
    clean,
    decode,
    ip,
    text,
)
from trustgrid.schemas.event import SourceType

_FIELDS = 10
_SIZE = re.compile(r"[0-9]{1,18}")


class SquidParser:
    name = "squid"
    source_type = SourceType.PROXY
    description = "Squid native access.log, one request per line"

    def parse(self, data: bytes, *, max_records: int = DEFAULT_MAX_RECORDS) -> ParseResult:
        result = ParseResult(parser=self.name)
        for number, raw in enumerate(decode(data).splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if result.total >= max_records:
                result.truncated = True
                break
            try:
                result.records.append(self._record(number, line))
            except ValueError as error:
                result.errors.append(ParseError(number, "bad_line", str(error) or None))
        return result

    def _record(self, number: int, line: str) -> ParsedRecord:
        parts = line.split()
        if len(parts) < _FIELDS:
            raise ValueError("fields")
        try:
            when = float(parts[0])
            elapsed = int(parts[1])
            size = int(parts[4])
        except ValueError:
            raise ValueError("number") from None
        code, _, status_text = parts[3].partition("/")
        if not code or not status_text.isdigit():
            raise ValueError("result")
        status = int(status_text)
        method, url, user = parts[5].upper(), parts[6], parts[7]
        outcome: Outcome | None = None
        if code.startswith("TCP_DENIED") or 400 <= status <= 599:
            outcome = "failure"
        elif 200 <= status <= 399:
            outcome = "success"
        # Squid's log_mime_hdrs puts [headers] here instead: only a number is a size.
        sent = int(parts[10]) if len(parts) > _FIELDS and _SIZE.fullmatch(parts[10]) else None
        client = parts[2]
        host = urlsplit(url if "://" in url else f"//{url}").hostname
        who = user if user != "-" else client
        return ParsedRecord(
            line=number,
            source_type=self.source_type.value,
            timestamp=when,
            action=method.lower(),
            actor_id=who[:MAX_TEXT],
            actor_name=who[:MAX_TEXT],
            target_type="host" if method == "CONNECT" else "url",
            target_id=url[:MAX_TEXT],
            outcome=outcome,
            src_ip=ip(client),
            attributes=clean(
                {
                    "result_code": code,
                    "status": status,
                    "bytes": size,
                    "bytes_sent": sent,
                    "elapsed_ms": elapsed,
                    "peer": parts[8],
                    "content_type": text(parts[9]) if parts[9] != "-" else None,
                    "domain": host,
                }
            ),
            raw=line[:MAX_TEXT],
        )
