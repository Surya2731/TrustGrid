"""Request and response shapes for alerts and incidents (TEL-04, TEL-09, RSP-05, RSP-06)."""

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, field_validator

from trustgrid.incidents.priority import HOW_IT_IS_RANKED

AlertStatus = Literal["open", "acknowledged", "dismissed"]
IncidentStatus = Literal["open", "investigating", "contained", "closed"]
IncidentSeverity = Literal["low", "medium", "high", "critical"]
Id = Annotated[str, Field(pattern=r"^[\x21-\x7e]{1,36}$")]


class PriorityReason(BaseModel):
    text: str = Field(description="Why, in words a person can check")
    points: int


class StoredAlert(BaseModel):
    id: str
    organization_id: str
    rule_id: str
    rule_name: str
    rule_version: str
    severity: IncidentSeverity
    technique: str
    tactic: str | None = Field(default=None, description="ATT&CK tactic, e.g. exfiltration")
    entity: str = Field(description="Who or what it is about, as the rule grouped it")
    identity_id: str | None = Field(description="The identity it is about, when it is known")
    surfaces: list[str]
    sources: list[str] = Field(description="Source ids of its events")
    first_seen: datetime
    last_seen: datetime
    fired_at: datetime
    detected_at: datetime = Field(description="When TRUSTGRID raised it")
    event_count: int
    occurrences: int = Field(description="Duplicates merged into it, itself included")
    event_ids: list[str] = Field(description="Some of its events (at most 25)")
    message: str
    evidence: dict[str, Any]
    priority: int = Field(ge=0, le=100, description=f"Higher first. {HOW_IT_IS_RANKED}")
    priority_reasons: list[PriorityReason]
    status: AlertStatus
    status_reason: str | None
    incident_id: str | None
    incident_reference: str | None
    synthetic: bool


class AlertPage(BaseModel):
    items: list[StoredAlert]
    total: int
    page: int
    page_size: int
    by_severity: dict[str, int] = Field(description="Over every alert the filters match")
    by_status: dict[str, int]


class AlertPatch(BaseModel):
    status: AlertStatus
    reason: str | None = Field(default=None, max_length=500, description="Required to dismiss")


class AlertsTriage(BaseModel):
    ids: list[Id] = Field(
        min_length=1,
        max_length=200,
        description="Each once",
        json_schema_extra={"uniqueItems": True},
    )
    status: Literal["acknowledged", "dismissed"]
    reason: str | None = Field(
        default=None, max_length=500, description="For all of them. Required to dismiss"
    )

    @field_validator("ids")
    @classmethod
    def _each_once(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("An alert is in the list more than once")
        return value


class AlertUnchanged(BaseModel):
    id: str
    reason: str = Field(
        description="Why, as a sentence for people. The same for an alert that does not exist and "
        "for one of another organization"
    )


class AlertsTriaged(BaseModel):
    changed: list[str] = Field(description="Ids, in the order they were sent")
    unchanged: list[AlertUnchanged]


class DetectionRun(BaseModel):
    since: datetime
    until: datetime
    scanned_events: int
    truncated: bool
    new_alerts: int
    updated_alerts: int
    new_incidents: int
    updated_incidents: int


IncidentLabel = Literal["data_extortion", "ransomware", "fast_exfiltration"]


class IncidentSurface(BaseModel):
    surface: str
    label: str
    seen: bool = Field(description="The incident has events there")
    logs: bool = Field(
        description="Logs of it arrived in the time of the incident. False and not seen: a blind "
        "spot, so nobody can say that nothing happened there"
    )


class IncidentSummary(BaseModel):
    id: str
    organization_id: str
    reference: str = Field(description="Short name, unique in its organization, e.g. INC-0007")
    title: str
    status: IncidentStatus
    severity: IncidentSeverity
    base_severity: IncidentSeverity = Field(
        description="The highest severity among its alerts, before the multi-surface bonus"
    )
    priority: int
    entities: list[str]
    surfaces: list[str]
    alert_count: int
    labels: list[IncidentLabel] = Field(default=[], description="What kind of attack it looks like")
    time_to_exfil_minutes: float | None = Field(
        default=None, description="First compromise to data leaving. None: no theft seen, not zero"
    )
    faster_than_benchmark: bool = Field(
        default=False, description="Data left in under 72 minutes, the fastest quarter of attacks"
    )
    first_seen: datetime
    last_seen: datetime
    opened_at: datetime
    updated_at: datetime = Field(
        description="When it last changed, to the microsecond. Send it back unchanged as "
        "`seen_updated_at`"
    )
    contained_at: datetime | None
    closed_at: datetime | None
    assignee_id: str | None
    assignee_email: str | None
    synthetic: bool


class IncidentPage(BaseModel):
    items: list[IncidentSummary]
    total: int
    page: int
    page_size: int
    by_status: dict[str, int]
    by_severity: dict[str, int]


class IncidentActivity(BaseModel):
    id: str
    at: datetime
    kind: Literal["created", "status", "assigned", "note", "evidence", "alert", "edited"]
    text: str
    author_email: str | None = Field(
        description="None: TRUSTGRID itself. An organization's own users see `Platform team` for "
        "platform staff"
    )


class IncidentEvidence(BaseModel):
    id: str
    event_id: str
    ts: datetime
    source_type: str
    source_id: str
    surface: str
    action: str
    outcome: str
    actor: str
    target: str | None
    note: str | None
    added_by: str | None
    added_at: datetime


class IncidentDetail(IncidentSummary):
    summary: str = Field(description="What happened, built from the alerts")
    compromised_at: datetime | None = None
    exfiltrated_at: datetime | None = None
    surface_coverage: list[IncidentSurface] = Field(default=[], description="Every surface")
    resolution: str | None
    created_by: str | None = Field(description="None: correlation created it")
    next_statuses: list[IncidentStatus] = Field(description="Where it may move from here")
    alerts: list[StoredAlert] = Field(description="The 200 most urgent; alert_count has them all")
    activity: list[IncidentActivity] = Field(description="Oldest first")
    evidence: list[IncidentEvidence]


class IncidentCreate(BaseModel):
    alert_ids: list[Id] = Field(min_length=1, max_length=100)
    title: str | None = Field(default=None, min_length=1, max_length=200)


class IncidentPatch(BaseModel):
    status: IncidentStatus | None = None
    resolution: str | None = Field(
        default=None, max_length=2000, description="Required to close an incident"
    )
    assignee_id: str | None = Field(default=None, description="Empty text: nobody")
    title: str | None = Field(default=None, min_length=1, max_length=200)
    seen_updated_at: datetime | None = Field(
        default=None,
        description="The `updated_at` of the incident when it was opened for editing. When a "
        "field sent here was changed after that: 409 `incident_changed`, and nothing is saved",
    )


class IncidentNoteCreate(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


class IncidentEvidenceCreate(BaseModel):
    event_ids: list[Id] = Field(min_length=1, max_length=100)
    note: str | None = Field(default=None, max_length=500)


class Assignee(BaseModel):
    id: str
    email: str


class MetricsWeek(BaseModel):
    week_start: datetime
    incidents: int
    mttd_minutes: float | None = Field(description="None: nothing to average, never zero")
    mttr_minutes: float | None


class IncidentMetrics(BaseModel):
    open_incidents: int = Field(description="Not closed")
    open_critical: int
    unassigned: int
    open_alerts: int
    mttd_minutes: float | None = Field(description="First compromise to first alert, on average")
    mttr_minutes: float | None = Field(description="First alert to contained, on average")
    detected: int = Field(description="Incidents behind the MTTD")
    contained: int = Field(description="Incidents behind the MTTR")
    weeks: list[MetricsWeek] = Field(description="Oldest first, weeks with none included")
