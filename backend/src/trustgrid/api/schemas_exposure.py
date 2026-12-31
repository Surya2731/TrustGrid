"""Shapes for dependency review, remote tools, infrastructure and people risk
(TRM-09, TRM-11, TRM-12, IDN-13)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

FindingSeverity = Literal["info", "low", "medium", "high", "critical"]


class ReviewFlag(BaseModel):
    code: Literal[
        "install_script", "lookalike", "unpinned", "new", "version_changed", "unknown_registry"
    ]
    severity: FindingSeverity
    text: str


class DependencyReview(BaseModel):
    project_id: str
    organization_id: str
    project: str
    ecosystem: str
    package: str
    version: str | None
    previous_version: str | None
    direct: bool
    path: list[str]
    first_seen: datetime
    flags: list[ReviewFlag] = Field(min_length=1, description="Most serious first")


class DependencyReviewPage(BaseModel):
    items: list[DependencyReview]
    total: int
    page: int
    page_size: int
    by_code: dict[str, int]


class RemoteTool(BaseModel):
    key: str = Field(description="The value to put on the approved_remote_tools list")
    tool: str = Field(description="Its name, for people")
    vendor: str
    host: str
    organization_id: str
    status: Literal["approved", "unapproved"]
    reason: str
    accounts: list[str]
    installed_at: datetime | None = Field(description="None: only its use was seen")
    first_seen: datetime
    last_seen: datetime
    events: int


class RemoteToolList(BaseModel):
    items: list[RemoteTool]
    approved: int
    unapproved: int
    hosts_seen: int = Field(description="0: no endpoint log to look at, so not a clean bill")
    truncated: bool = Field(description="Older events were not looked at")


AssetKind = Literal["hypervisor", "vpn", "firewall", "edge", "management", "other"]


class AssetFinding(BaseModel):
    code: Literal["no_owner", "no_logs", "logs_stopped", "internet_facing", "known_exploited"]
    severity: FindingSeverity
    text: str


class InfraAsset(BaseModel):
    id: str
    organization_id: str
    name: str
    kind: AssetKind
    vendor: str | None
    product: str | None
    version: str | None
    address: str | None
    owner: str | None
    environment: str | None
    internet_facing: bool
    log_source_id: str | None
    last_event_at: datetime | None
    known_exploited: list[str] = Field(description="Vulnerability ids known to be used in attacks")
    controls: list[str] = Field(description="What limits the exposure, e.g. waf, virtual_patch")
    findings: list[AssetFinding]
    synthetic: bool
    updated_at: datetime


class InfraAssetList(BaseModel):
    items: list[InfraAsset]
    by_kind: dict[str, int]
    without_owner: int
    without_logs: int


class PersonSignal(BaseModel):
    code: Literal[
        "shared_device", "shared_payment", "shared_phone", "shared_resume", "geo_mismatch",
        "timezone_mismatch",
    ]  # fmt: skip
    severity: FindingSeverity
    text: str
    shared_with: list[str] = Field(description="References of the other people")


class PersonRisk(BaseModel):
    id: str
    organization_id: str
    reference: str
    name: str
    kind: Literal["candidate", "contractor", "employee"]
    level: Literal["low", "medium", "high"]
    score: int = Field(ge=0, le=100)
    signals: list[PersonSignal]
    review: Literal["none", "checking", "cleared", "confirmed"] = Field(
        description="What a person decided. TRUSTGRID never rejects anyone by itself"
    )
    review_note: str | None
    reviewed_by: str | None
    reviewed_at: datetime | None
    synthetic: bool
    updated_at: datetime


class PersonRiskList(BaseModel):
    items: list[PersonRisk]
    total: int
    page: int
    page_size: int
    by_level: dict[str, int]


class PersonReview(BaseModel):
    review: Literal["checking", "cleared", "confirmed"]
    note: str = Field(min_length=1, max_length=500, description="Why")


class DeletedCount(BaseModel):
    deleted: int
