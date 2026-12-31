"""Shapes for playbooks, runs, elevation, verification and exposure ranking
(RSP-01 to RSP-04, RSP-07, RSP-08, IDN-14)."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from trustgrid.api.schemas_exposure import InfraAsset

RunStatus = Literal[
    "waiting_approval", "running", "done", "failed", "blocked", "rejected", "rolled_back"
]
StepStatus = Literal[
    "waiting", "running", "done", "no_change", "skipped", "failed", "timed_out", "planned"
]
TargetKind = Literal["account", "grant", "key", "host", "address", "none"]


class PlaybookStep(BaseModel):
    name: str
    action: str
    target: str = Field(description="As written, e.g. ${incident.actor}")
    condition: str | None
    timeout_seconds: int
    on_error: Literal["stop", "continue"]
    reversible: bool


class Playbook(BaseModel):
    id: str
    name: str
    description: str
    version: str
    source: Literal["built_in", "yours"]
    mode: Literal["manual", "auto"] = Field(description="manual: always waits for a person")
    trigger: str = Field(description="When it is suggested or started, in words")
    steps: list[PlaybookStep]
    problem: str | None = Field(description="Set when the file could not be read; it cannot run")


class PlaybookList(BaseModel):
    items: list[Playbook]
    action_mode: Literal["dry_run", "approval", "auto"] = Field(
        description="dry_run: nothing is changed, whatever a playbook says"
    )
    simulated: bool = Field(description="True: actions reach simulated systems only")


class RunCreate(BaseModel):
    incident_id: str = Field(min_length=1, max_length=36)
    dry_run: bool = Field(default=True, description="Say what would happen and change nothing")
    live: bool = Field(
        default=False, description="On the connected real systems instead of the simulated ones"
    )


class RunAction(BaseModel):
    id: str
    position: int
    name: str
    action: str
    target_kind: TargetKind
    target: str | None
    status: StepStatus
    reason: str | None = Field(description="Why it was skipped, failed or changed nothing")
    before: dict[str, Any] | None
    after: dict[str, Any] | None
    reversible: bool
    rollback: Literal["none", "done", "failed", "irreversible"]
    rollback_reason: str | None
    started_at: datetime | None
    finished_at: datetime | None


class RunSummary(BaseModel):
    id: str
    organization_id: str
    reference: str = Field(description="e.g. RUN-0003")
    playbook_id: str
    playbook_name: str
    playbook_version: str
    incident_id: str | None
    incident_reference: str | None
    dry_run: bool
    live: bool = Field(default=False, description="Acts on real systems")
    started_by_rule: bool = Field(description="An automatic playbook, not a person, asked for it")
    status: RunStatus
    affected: int = Field(description="Accounts, hosts and other things it acts on")
    blocked_reasons: list[str]
    requested_by: str | None
    decided_by: str | None
    decision_reason: str | None
    created_at: datetime
    finished_at: datetime | None
    can_roll_back: bool


class RunDetail(RunSummary):
    actions: list[RunAction] = Field(description="In order")


class RunPage(BaseModel):
    items: list[RunSummary]
    total: int
    page: int
    page_size: int
    by_status: dict[str, int]


class Reason(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class ResponseStop(BaseModel):
    """The emergency stop: while it is on, no playbook acts on anything. Undoing goes on."""

    stopped: bool
    since: datetime | None = Field(description="Null while it is off, as the two below")
    by: str | None
    reason: str | None


class ResponseStopChange(BaseModel):
    stopped: bool = Field(description="True: switch the stop on. False: lift it")
    reason: str = Field(min_length=1, max_length=500)


class SimulatedTarget(BaseModel):
    organization_id: str
    kind: TargetKind
    ref: str
    state: dict[str, Any]
    changed_by_run: str | None = Field(description="Reference of the last run that changed it")
    updated_at: datetime


class SimulatedTargetPage(BaseModel):
    items: list[SimulatedTarget]
    total: int
    page: int
    page_size: int


ElevationStatus = Literal["pending", "active", "rejected", "expired", "revoked"]


class ElevationCreate(BaseModel):
    identity_id: str = Field(min_length=1, max_length=36, description="Who gets the role")
    role: str = Field(min_length=1, max_length=255)
    scope: str = Field(default="*", min_length=1, max_length=255)
    reason: str = Field(min_length=1, max_length=500)
    duration_minutes: int = Field(ge=15, le=1440)


class Elevation(BaseModel):
    id: str
    organization_id: str
    identity_id: str | None
    identity_name: str
    role: str
    scope: str
    reason: str
    duration_minutes: int
    status: ElevationStatus
    requested_by: str
    requested_at: datetime
    decided_by: str | None
    decided_at: datetime | None
    decision_reason: str | None
    expires_at: datetime | None = Field(description="Counted from the approval")
    ended_at: datetime | None
    can_decide: bool = Field(description="False for your own request")


class ElevationPage(BaseModel):
    items: list[Elevation]
    total: int
    page: int
    page_size: int
    by_status: dict[str, int]


VerificationType = Literal[
    "password_reset", "mfa_reset", "remote_hire", "payment_change", "access_request"
]
VerificationChannel = Literal[
    "phone_on_file", "in_person", "video_call", "manager", "email", "chat"
]


class VerificationCreate(BaseModel):
    request_type: VerificationType
    subject: str = Field(min_length=1, max_length=255, description="The account or person")
    requested_via: VerificationChannel
    note: str | None = Field(default=None, max_length=500)


class VerificationComplete(BaseModel):
    channel: VerificationChannel = Field(description="Must differ from the one it came through")
    passed: bool
    evidence: str = Field(min_length=1, max_length=500, description="What was checked. No secrets")


class Verification(BaseModel):
    id: str
    organization_id: str
    request_type: VerificationType
    subject: str
    requested_via: VerificationChannel
    note: str | None
    status: Literal["pending", "verified", "failed", "expired", "used"]
    channel: VerificationChannel | None
    evidence: str | None
    created_by: str
    created_at: datetime
    completed_by: str | None
    completed_at: datetime | None
    expires_at: datetime
    action: str | None = Field(description="What it allows once verified; none: only a record")


class VerificationPage(BaseModel):
    items: list[Verification]
    total: int
    page: int
    page_size: int
    by_status: dict[str, int]


class RankReason(BaseModel):
    text: str
    points: int = Field(description="Below zero: it lowers the rank")


class RankedAsset(BaseModel):
    rank: int
    score: int = Field(ge=0, le=100)
    reasons: list[RankReason]
    asset: InfraAsset


class ExposureRanking(BaseModel):
    items: list[RankedAsset] = Field(description="Most urgent first")
    total: int
