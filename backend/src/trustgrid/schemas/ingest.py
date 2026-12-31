"""What an ingest returns and what the quarantine holds (TEL-02)."""

from datetime import datetime
from typing import Any

from pydantic import Field

from trustgrid.schemas.common import FrozenModel

REPORTED_ERRORS = 100  # the report lists this many; the quarantine holds the rest


class IngestError(FrozenModel):
    line: int
    reason: str
    field: str | None = None


class IngestReport(FrozenModel):
    parser: str
    source_id: str
    received: int = Field(description="Records read, good or bad")
    accepted: int = Field(description="New events saved")
    duplicates: int = Field(description="Already saved (same source and content): skipped")
    quarantined: int = Field(description="Records not turned into events")
    quarantine_stored: int = Field(description="Of those, how many are kept to look at")
    truncated: bool = Field(description="The file had more records than the limit")
    reasons: dict[str, int] = Field(description="Quarantined count by reason")
    newest_event_at: datetime | None = Field(
        default=None, description="When the newest event in the file happened"
    )
    errors: list[IngestError] = Field(description=f"The first {REPORTED_ERRORS} problems")


class QuarantineEntry(FrozenModel):
    id: str
    quarantined_at: datetime
    parser: str
    source_id: str
    line: int
    reason: str
    field: str | None = None
    record: str | dict[str, Any] | None = None
    synthetic: bool
