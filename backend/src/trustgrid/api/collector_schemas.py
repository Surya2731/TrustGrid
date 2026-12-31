"""What the collector endpoints take and return (TEL-12, TEL-15, TEL-16, TEL-17)."""

from datetime import datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from trustgrid.collect.health import SourceStatus
from trustgrid.schemas.collector import CollectorRun, RunStatus, Transport

SOURCE_NAME = r"^[a-z0-9][a-z0-9_.-]{0,63}$"
Interval = Annotated[int, Field(ge=5, le=1440, description="Minutes between runs")]
Name = Annotated[str, Field(min_length=1, max_length=100, pattern=r"\S")]
Credential = Annotated[str, Field(min_length=1, max_length=4096, description="Stored encrypted")]
SettingValues = Annotated[dict[str, Annotated[str, Field(max_length=255)]], Field(max_length=10)]


class PackSettingOut(BaseModel):
    name: str
    label: str
    example: str
    help: str | None = None


class PackApiOut(BaseModel):
    settings: list[PackSettingOut]
    credential_label: str
    credential_help: str
    scopes: list[str] = Field(description="The access to grant: read-only")
    hosts: list[str] = Field(description="The only hosts this pack ever contacts")
    first_days: int = Field(description="How far back the first pull goes")


class PackOut(BaseModel):
    id: str
    version: str
    name: str
    vendor: str
    summary: str
    parser: str
    source_type: str
    transports: list[Transport]
    collects: list[str]
    how_to_export: list[str]
    file_types: list[str]
    interval_minutes: int
    silent_after_hours: int
    api: PackApiOut | None = None
    collectors: int = Field(description="How many collectors use it, of those you can see")


class SampleEvent(BaseModel):
    ts: datetime
    action: str
    actor: str
    outcome: str
    src_ip: str | None = None
    target: str | None = None


class PackDetail(PackOut):
    sample_events: list[SampleEvent] = Field(description="The pack's sample log, as events")
    sample_refused: int


class PackList(BaseModel):
    items: list[PackOut]
    outbound_calls: bool = Field(description="Whether this installation may read vendor APIs")


class CollectorCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pack_id: str = Field(max_length=32)
    name: Name
    source_id: str = Field(pattern=SOURCE_NAME, description="The name its events carry")
    transport: Transport = Transport.FOLDER
    settings: SettingValues = {}
    credential: Credential | None = Field(default=None, repr=False)
    scopes: list[str] | None = Field(
        default=None, max_length=20, description="What the credential may do, if you know"
    )
    interval_minutes: Interval | None = None
    time_zone: str = Field(default="UTC", max_length=64)


class CollectorUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name | None = None
    enabled: bool | None = None
    interval_minutes: Interval | None = None
    time_zone: str | None = Field(default=None, max_length=64)
    settings: SettingValues | None = None
    credential: Credential | None = Field(default=None, repr=False)
    scopes: list[str] | None = Field(default=None, max_length=20)

    @model_validator(mode="after")
    def _something_to_change(self) -> "CollectorUpdate":
        if not self.given():
            raise ValueError("Give something to change")
        return self

    def given(self) -> dict[str, Any]:
        return {k: v for k in self.model_fields_set if (v := getattr(self, k)) is not None}


class HealthOut(BaseModel):
    status: SourceStatus
    reason: str
    needs_attention: bool


class CollectorOut(BaseModel):
    id: str
    organization_id: str
    name: str
    pack_id: str
    pack_name: str
    source_id: str
    transport: Transport
    enabled: bool
    interval_minutes: int
    time_zone: str
    settings: dict[str, str]
    has_credential: bool
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    last_success_at: datetime | None = None
    last_event_at: datetime | None = None
    last_status: RunStatus | None = None
    last_error: str | None = None
    failures: int
    synthetic: bool
    health: HealthOut


class CollectorDetail(CollectorOut):
    files_waiting: int = Field(description="Files in the inbox (0 for an API collector)")
    files_failed: int = Field(description="Files that could not be read, kept to look at")
    runs: list[CollectorRun] = Field(description="Newest first")


class CollectorList(BaseModel):
    items: list[CollectorOut]
    total: int


class SourceOut(BaseModel):
    organization_id: str
    source_id: str
    source_type: str
    events: int
    last_event_at: datetime | None = None
    lag_minutes: int | None = None
    collector_id: str | None = None
    collector_name: str | None = None
    health: HealthOut


class CoverageOut(BaseModel):
    source_type: str
    label: str
    covered: bool
    sources: list[str]
    packs: list[str]


class SourceHealthResponse(BaseModel):
    items: list[SourceOut]
    needs_attention: int
    coverage: list[CoverageOut]
