"""Shapes for detection coverage, scenario replay and reference lists (TEL-06, TEL-07, PLT-04)."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field

ListName = Literal[
    "approved_remote_tools",
    "trusted_domains",
    "breached_accounts",
    "approved_changes",
    "maintenance_windows",
    "approved_registries",
]


class CoverageRule(BaseModel):
    id: str
    name: str
    severity: str
    enabled: bool


class AttackTechnique(BaseModel):
    id: str = Field(description="e.g. T1078 or T1550.004")
    name: str
    tactic: str
    top: bool = Field(description="One of the techniques the threat report names")
    rules: list[CoverageRule] = Field(description="Switched-off rules included")
    status: Literal["covered", "no_data", "off", "gap"] = Field(
        description="covered: a rule is on and its logs arrive. no_data: a rule is on, but no log "
        "it reads has arrived in 30 days. off: every rule is switched off. gap: no rule"
    )
    missing_sources: list[str] = Field(description="Kinds of log its rules need and do not get")
    alerts_30d: int


class AttackCoverage(BaseModel):
    techniques: list[AttackTechnique]
    covered: int
    total: int
    top_covered: int
    top_total: int
    rules_without_technique: list[str] = Field(description="Ids of your own rules that name none")


class SurfaceCoverage(BaseModel):
    surface: str
    label: str
    covered: bool = Field(description="Events arrived in the last 30 days")
    events_30d: int
    last_event_at: datetime | None
    sources: list[str]
    rules: int = Field(description="Switched-on rules that read it")
    incidents_30d: int = Field(description="Incidents that touched it")


class SurfaceReport(BaseModel):
    surfaces: list[SurfaceCoverage]
    covered: int
    total: int
    score: int = Field(ge=0, le=100)
    blind_spots: list[str] = Field(description="Ids of the surfaces that are not covered")


class ReferenceEntry(BaseModel):
    id: str
    organization_id: str
    list_name: ListName
    value: str
    scope: str | None = Field(description="Only on this host; none: everywhere")
    starts_at: datetime | None
    ends_at: datetime | None
    note: str | None
    created_by: str | None
    created_at: datetime
    synthetic: bool


class ReferenceList(BaseModel):
    name: ListName
    label: str
    description: str = Field(description="What goes in it, and which rules read it")
    built_in: list[str] = Field(description="Values TRUSTGRID ships; they cannot be removed")
    entries: list[ReferenceEntry]


class ReferenceLists(BaseModel):
    items: list[ReferenceList]


class ReferenceEntryCreate(BaseModel):
    value: Annotated[str, Field(min_length=1, max_length=255)]
    scope: str | None = Field(default=None, min_length=1, max_length=255)
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    note: str | None = Field(default=None, max_length=500)


class ScenarioInfo(BaseModel):
    id: str = Field(description="SC-01 to SC-12")
    name: str
    narrative: str
    expected_rules: list[str]
    expected_outcome: str
    surfaces: list[str]
    benign: bool = Field(description="True: nothing high may fire")


class ScenarioList(BaseModel):
    items: list[ScenarioInfo]


class ReplayAlert(BaseModel):
    rule_id: str
    rule_name: str
    severity: str
    entity: str
    minutes: float = Field(description="Minutes after the first attack event")
    message: str
    expected: bool


class ReplayResult(BaseModel):
    scenario_id: str
    events: int
    passed: bool
    expected_rules: list[str]
    fired_rules: list[str]
    missed_rules: list[str]
    unexpected_rules: list[str]
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float | None = Field(ge=0, le=1, description="None: nothing fired")
    recall: float | None = Field(ge=0, le=1, description="None: nothing was expected")
    alerts: list[ReplayAlert] = Field(description="Oldest first, at most 200")


class ScenarioPlay(BaseModel):
    scenario_id: str
    events: int
    new_alerts: int
    incident_ids: list[str] = Field(description="Incidents opened or extended, most urgent first")
