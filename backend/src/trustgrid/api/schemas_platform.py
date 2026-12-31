"""Shapes for the coverage board, settings, exports, the guided demo, single sign-on and live
connections (UI-09, UI-11, UI-12, UI-14, FND-16, RSP-10)."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field

from trustgrid.api.schemas_detection import ReplayResult

BuildStatus = Literal["done", "in_progress", "not_started"]


class ProblemFeature(BaseModel):
    id: str
    name: str
    sprint: str
    status: BuildStatus
    tests: int
    tests_green: int


class ProblemCoverage(BaseModel):
    """One problem of the threat report, and what the product does about it."""

    id: str = Field(description="P1 to P17")
    statement: str
    pillar: str
    evidence: str = Field(description="What the report found")
    status: BuildStatus = Field(description="done only when every feature is done and green")
    features: list[ProblemFeature]
    feature_count: int
    features_done: int
    tests: int
    tests_green: int


class ProblemCoverageBoard(BaseModel):
    items: list[ProblemCoverage] = Field(description="All 17, in the order of the report")
    as_of: datetime = Field(description="When the plan was last read into the product")
    note: str = Field(description="What the numbers mean, and what they do not")


# strict: true is not 1, and 1 is not true
SettingValue = Annotated[bool, Field(strict=True)] | Annotated[int, Field(strict=True)] | list[str]


class SettingItem(BaseModel):
    key: str
    group: Literal["identity", "keys", "integrations", "detection", "response"]
    label: str
    description: str
    type: Literal["number", "names", "yes_no"]
    unit: str | None = Field(description="e.g. days")
    value: SettingValue = Field(description="In force now")
    default: SettingValue = Field(description="From the environment, or the product")
    minimum: int | None
    maximum: int | None
    changed: bool = Field(description="An administrator set it here")
    updated_by: str | None
    updated_at: datetime | None


class SettingsView(BaseModel):
    version: str = Field(
        description="Send it back with a change. Every stored change gives a new one"
    )
    items: list[SettingItem]


class SettingsUpdate(BaseModel):
    """All or nothing: one value that is not allowed, and nothing is saved."""

    version: str = Field(
        min_length=1,
        max_length=64,
        description="The one last read. If somebody changed a setting since, nothing is saved",
    )
    values: dict[Annotated[str, Field(max_length=64)], SettingValue | None] = Field(
        min_length=1, max_length=64, description="null goes back to the default"
    )


ReportFormat = Literal["md", "pdf"]
ExportKind = Literal[
    "identities", "findings", "integrations", "incidents", "alerts", "packages", "infrastructure",
    "runs", "audit",
]  # fmt: skip


class DemoState(BaseModel):
    available: bool
    reason: str | None = Field(description="Why not, e.g. real-data mode")
    organization_id: str | None = Field(description="The demo's own organization, once started")
    played: list[str] = Field(description="Scenarios played in it, e.g. SC-01")


class DemoStart(BaseModel):
    scenario_id: str = Field(pattern=r"^SC-\d{2}$")


class DemoRun(BaseModel):
    state: DemoState
    organization_id: str
    incident_ids: list[str] = Field(description="Most urgent first")
    replay: ReplayResult = Field(description="The same story, for the walkthrough to play")


class SsoInfo(BaseModel):
    enabled: bool
    label: str = Field(description="For the button, e.g. Sign in with Entra ID")
    enforced: bool = Field(description="Passwords work only for the listed emergency accounts")


LiveKind = Literal["entra", "okta", "aws"]


class LiveConnection(BaseModel):
    """A real system that approved actions may reach. The credential never comes back."""

    id: str
    organization_id: str
    kind: LiveKind
    name: str
    enabled: bool
    settings: dict[str, str] = Field(description="e.g. tenant or domain; never a secret")
    checked_at: datetime | None = Field(description="Last successful read-only check")
    problem: str | None
    created_by: str
    created_at: datetime


class LiveConnectionList(BaseModel):
    items: list[LiveConnection]
    allowed: bool
    how_to_enable: str | None = Field(description="Which settings are missing, in words")


class LiveConnectionCreate(BaseModel):
    kind: LiveKind
    name: str = Field(min_length=1, max_length=120)
    settings: dict[str, Annotated[str, Field(max_length=255)]] = Field(max_length=8)
    credential: dict[str, Annotated[str, Field(max_length=4096)]] = Field(max_length=4)


class LiveConnectionPatch(BaseModel):
    enabled: bool
