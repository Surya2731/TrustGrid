"""Ingest a log file: parse it, turn each record into an event, quarantine what cannot be (TEL-02).

Every record read ends up in exactly one place: saved as a new event, skipped as a duplicate of an
event already saved, or quarantined with a reason. Nothing is dropped silently, and one bad record
never stops the rest. The caller commits.
"""

import base64
import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, tzinfo
from uuid import uuid4

from sqlalchemy.orm import Session

from trustgrid.auth.secret_box import SecretBox, box_from_settings
from trustgrid.core.config import Settings
from trustgrid.db.repositories import EventRepository, QuarantineRepository
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.ingest.logs import parse_logs
from trustgrid.ingest.logs.base import DEFAULT_MAX_RECORDS, ParseResult
from trustgrid.ingest.normalize import Rejected, normalize
from trustgrid.schemas.event import Event
from trustgrid.schemas.ingest import REPORTED_ERRORS, IngestError, IngestReport, QuarantineEntry

DEFAULT_QUARANTINE_MAX = 50_000
_DEMO_KEY = base64.urlsafe_b64encode(b"trustgrid demo data, not secret!")
AGAIN_WITHIN = timedelta(days=2)  # longer than any collector's overlap
MAX_QUARANTINED_RECORD_BYTES = 4096  # a larger original is not kept in the quarantine


@dataclass(frozen=True)
class Prepared:
    """What a log file gave, ready to be stored."""

    parsed: ParseResult
    source_id: str
    moment: datetime
    synthetic: bool
    events: list[Event]
    problems: list[tuple[int, Rejected, object]]  # (line, why, the original if any)


class EventIngestService:
    """`prepare` reads the file and touches no database; `store` writes. Whoever holds the write
    lock (api/locks.py) should hold it for `store` only: reading a large or hostile file takes
    time, and every organization waits for that lock."""

    def __init__(self, session: Session, settings: Settings | None = None) -> None:
        # Without settings (the demo loader) the defaults apply.
        self._session = session
        self._max_records = settings.ingest_max_records if settings else DEFAULT_MAX_RECORDS
        self._prompt_mac = _prompt_mac(settings)
        self._quarantine_max = settings.quarantine_max_rows if settings else DEFAULT_QUARANTINE_MAX

    def run(
        self,
        *,
        parser: str,
        source_id: str,
        data: bytes,
        zone: tzinfo = UTC,
        synthetic: bool = False,
        now: datetime | None = None,
        again: bool = False,
    ) -> IngestReport:
        """Both steps at once, for a caller that needs no lock."""
        prepared = self.prepare(
            parser=parser, source_id=source_id, data=data, zone=zone, synthetic=synthetic, now=now
        )
        return self.store(prepared, again=again)

    def process(
        self,
        parsed: ParseResult,
        *,
        source_id: str,
        zone: tzinfo = UTC,
        synthetic: bool = False,
        now: datetime | None = None,
        again: bool = False,
    ) -> IngestReport:
        """Turn parsed records into events and save them; quarantine what cannot be saved."""
        prepared = self._events(parsed, source_id, zone, synthetic, now or datetime.now(UTC))
        return self.store(prepared, again=again)

    def prepare(
        self,
        *,
        parser: str,
        source_id: str,
        data: bytes,
        zone: tzinfo = UTC,
        synthetic: bool = False,
        now: datetime | None = None,
    ) -> Prepared:
        parsed = parse_logs(parser, data, max_records=self._max_records)
        return self._events(parsed, source_id, zone, synthetic, now or datetime.now(UTC))

    def _events(
        self, parsed: ParseResult, source_id: str, zone: tzinfo, synthetic: bool, moment: datetime
    ) -> Prepared:
        organization_id = organization_for_insert(self._session)
        events: list[Event] = []
        problems: list[tuple[int, Rejected, object]] = []
        for error in parsed.errors:
            problems.append((error.line, Rejected(error.reason, error.field), None))
        for record in parsed.records:
            outcome = normalize(
                record,
                parser=parsed.parser,
                source_id=source_id,
                organization_id=organization_id,
                now=moment,
                zone=zone,
                synthetic=synthetic,
                prompt_mac=self._prompt_mac,
            )
            if isinstance(outcome, Rejected):
                problems.append((record.line, outcome, record.raw))
            else:
                events.append(outcome)
        problems.sort(key=lambda item: item[0])
        return Prepared(parsed, source_id, moment, synthetic, events, problems)

    def store(self, prepared: Prepared, *, again: bool = False) -> IngestReport:
        """`again`: the source sends some records twice on purpose (a collector whose pulls
        overlap), so a bad record already in the quarantine is not added a second time."""
        parsed, events, problems = prepared.parsed, prepared.events, prepared.problems
        parser, source_id = parsed.parser, prepared.source_id

        added, duplicates = EventRepository(self._session).insert_new(events)
        stored = self._quarantine(
            problems, parser, source_id, prepared.moment, prepared.synthetic, again
        )
        reasons = Counter(why.reason for _, why, _ in problems)
        return IngestReport(
            parser=parser,
            source_id=source_id,
            received=parsed.total,
            accepted=added,
            duplicates=duplicates,
            quarantined=len(problems),
            quarantine_stored=stored,
            truncated=parsed.truncated,
            reasons=dict(sorted(reasons.items())),
            newest_event_at=max((event.ts for event in events), default=None),
            errors=[
                IngestError(line=line, reason=why.reason, field=why.field)
                for line, why, _ in problems[:REPORTED_ERRORS]
            ],
        )

    def _quarantine(
        self,
        problems: list[tuple[int, Rejected, object]],
        parser: str,
        source_id: str,
        moment: datetime,
        synthetic: bool,
        again: bool,
    ) -> int:
        repository = QuarantineRepository(self._session)
        if again and problems:
            known = repository.recent_records(source_id, moment - AGAIN_WITHIN)
            problems = [p for p in problems if p[2] is None or _same(_kept(p[2])) not in known]
        room = max(0, self._quarantine_max - repository.count())
        entries = [
            QuarantineEntry(
                id=str(uuid4()),
                quarantined_at=moment,
                parser=parser,
                source_id=source_id,
                line=line,
                reason=why.reason,
                field=why.field,
                record=_kept(original),
                synthetic=synthetic,
            )
            for line, why, original in problems[:room]
        ]
        repository.add_many(entries)
        return len(entries)


def _prompt_mac(settings: Settings | None) -> Callable[[str], str]:
    """The keyed hash for AI prompts (TEL-14). The key is the installation's own; demo prompts are
    made up and published, so theirs is fixed."""
    box = box_from_settings(settings) if settings else SecretBox(_DEMO_KEY)
    return lambda prompt: box.mac(f"ai-prompt:{prompt}")


def _same(record: object) -> str:
    return json.dumps(record, sort_keys=True, default=str)


def _kept(original: object) -> str | dict[str, object] | None:
    if isinstance(original, str):
        return original if len(original) <= MAX_QUARANTINED_RECORD_BYTES else None
    if isinstance(original, dict):
        return original if len(repr(original)) <= MAX_QUARANTINED_RECORD_BYTES else None
    return None
