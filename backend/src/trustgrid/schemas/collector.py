"""Collectors: a pack connected for one organization, and what happened each time it ran."""

from datetime import datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import Field

from trustgrid.schemas.common import FrozenModel


class Transport(StrEnum):
    FOLDER = "folder"  # files that a person or a log shipper drops
    API = "api"  # read from the vendor over https


class Trigger(StrEnum):
    SCHEDULE = "schedule"
    MANUAL = "manual"
    UPLOAD = "upload"


class RunStatus(StrEnum):
    RUNNING = "running"
    OK = "ok"
    EMPTY = "empty"  # it worked, and there was nothing new
    PARTIAL = "partial"  # some files or records could not be used
    FAILED = "failed"
    BLOCKED = "blocked"  # outbound calls are switched off for this installation


class Collector(FrozenModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    organization_id: str
    name: str
    pack_id: str
    source_id: str
    transport: Transport
    enabled: bool = True
    interval_minutes: int
    time_zone: str = "UTC"
    settings: dict[str, str] = {}
    has_credential: bool = False
    checkpoint: datetime | None = None  # everything up to here has been read (api only)
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    last_success_at: datetime | None = None
    last_event_at: datetime | None = None
    lag_minutes: int | None = None  # how old the newest event was when it last arrived
    failures: int = 0  # in a row
    last_status: RunStatus | None = None
    last_error: str | None = None
    synthetic: bool = False
    created_at: datetime | None = None


class CollectorRun(FrozenModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    collector_id: str
    trigger: Trigger
    status: RunStatus
    started_at: datetime
    finished_at: datetime | None = None
    batches: int = 0  # files or pages read
    failed_batches: int = 0
    received: int = 0
    accepted: int = 0
    duplicates: int = 0
    quarantined: int = 0
    error_code: str | None = None
    error: str | None = None
