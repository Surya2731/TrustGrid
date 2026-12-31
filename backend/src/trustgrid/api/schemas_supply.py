"""Request and response shapes for the software supply chain (TRM-06, 07, 08, 10)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Ecosystem = Literal["pypi", "npm"]
ManifestKind = Literal["requirements", "package_lock", "package_json", "cyclonedx"]
AdvisorySeverity = Literal["low", "medium", "high", "critical"]


class SupplyProject(BaseModel):
    id: str
    organization_id: str
    name: str = Field(description="The application or build")
    manifest: str = Field(description="File it was read from")
    kind: ManifestKind
    ecosystem: Ecosystem | None = Field(description="None: more than one (an SBOM)")
    owner: str | None
    packages: int
    direct: int
    unpinned: int
    findings: int
    worst_severity: AdvisorySeverity | None
    complete: bool = Field(
        description="False: lines were left out, or the file lists direct dependencies only, so a "
        "package not found here may still be in use"
    )
    incomplete_reason: str | None = Field(description="Why, in words")
    problem_count: int = Field(description="Lines of the file that were left out")
    updated_at: datetime
    synthetic: bool


class SupplyProjectList(BaseModel):
    items: list[SupplyProject]
    packages: int
    affected_projects: int
    advisory_problems: int = Field(description="Advisory records that could not be read")


class SupplyPackage(BaseModel):
    ecosystem: Ecosystem
    name: str
    version: str | None = Field(description="None: not pinned to one version")
    requirement: str = Field(description="As the file states it")
    pinned: bool
    direct: bool
    dev: bool
    depth: int = Field(ge=1, description="1: a direct dependency")
    path: list[str] = Field(description="From the project's direct dependency down to this one")


class SupplyFinding(BaseModel):
    project_id: str
    project: str
    organization_id: str
    owner: str | None
    advisory_id: str
    aliases: list[str] = Field(description="Other names, e.g. the CVE")
    kind: Literal["vulnerable", "malicious"]
    severity: AdvisorySeverity
    title: str
    fixed_in: str | None
    certain: bool = Field(description="False: the version is not pinned, so it may be affected")
    package: SupplyPackage


class SupplyFindingPage(BaseModel):
    items: list[SupplyFinding]
    total: int
    page: int
    page_size: int
    by_severity: dict[str, int]
    advisory_problems: int = Field(description="Advisory records that could not be read")


class SupplyProjectDetail(SupplyProject):
    items: list[SupplyPackage]
    project_findings: list[SupplyFinding]
    problems: list["ManifestProblem"] = Field(description="The first 100")


class ManifestProblem(BaseModel):
    line: int | None
    message: str


class ManifestReport(BaseModel):
    project: SupplyProject
    replaced: bool = Field(description="An earlier list of this project was replaced")
    problems: list[ManifestProblem] = Field(description="Lines left out, and why")


class AffectedPackage(BaseModel):
    project_id: str
    project: str
    organization_id: str
    organization: str
    owner: str | None
    certain: bool = Field(description="False: it may end up on that version")
    advisory_ids: list[str] = Field(
        description="Known problems of the version in use; empty: none known, so it is only in use"
    )
    package: SupplyPackage


class AdvisoryOut(BaseModel):
    id: str
    aliases: list[str]
    ecosystem: Ecosystem
    package: str
    kind: Literal["vulnerable", "malicious"]
    severity: AdvisorySeverity
    title: str
    affected: str = Field(description="The versions, in words")
    fixed_in: str | None


class SupplyAffected(BaseModel):
    verdict: Literal["affected", "maybe", "in_use", "clear", "unknown"] = Field(
        description="affected: a known problem is in use. maybe: it may be. in_use: the package is "
        "used, with no known problem. clear: not used, and every list was complete. unknown: not "
        "found, but something could not be checked. Only `clear` is good news."
    )
    affected: bool = Field(description="Something is listed in `items`")
    message: str = Field(description="The answer in one sentence")
    advisories: list[AdvisoryOut]
    items: list[AffectedPackage]
    projects_checked: int = Field(description="0: no dependency list loaded, so not a clean bill")
    projects_incomplete: int = Field(description="Of those, lists known to leave something out")
    advisory_problems: int = Field(description="Advisory records that could not be read")


class AffectedIntegration(BaseModel):
    id: str
    organization_id: str
    organization: str
    name: str
    vendor: str
    source: str
    enabled: bool
    owner: str | None
    owner_state: str = Field(
        description="ok, none, departed, or unverified: no HR roster names this owner"
    )
    scopes: list[str]
    risk: str
    last_used: datetime | None


class VendorAffected(BaseModel):
    vendor: str
    verdict: Literal["affected", "off", "clear", "unknown"] = Field(
        description="off: every integration found is switched off. unknown: nothing to check, or a "
        "similar name is on record (`suggestions`). Only `clear` is good news."
    )
    affected: bool
    message: str
    suggestions: list[str] = Field(description="Vendors on record that may be the one meant")
    items: list[AffectedIntegration]
    integrations_checked: int


class RevocationStep(BaseModel):
    order: int
    phase: Literal["suspend", "disable", "rotate", "verify"]
    action: str
    target: str
    integration_id: str | None
    organization_id: str
    owner: str = Field(description="Who does it; never empty")
    owner_note: str | None = Field(description="Why somebody else was named")
    impact: str = Field(description="What stops working")


class RevocationPlan(BaseModel):
    vendor: str
    generated_at: datetime
    integrations: int
    steps: list[RevocationStep]
    note: str = Field(description="It is a plan: TRUSTGRID changes nothing")
