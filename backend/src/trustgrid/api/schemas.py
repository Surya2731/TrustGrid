"""Response models shared by the API. They exist so the OpenAPI document is accurate."""

from datetime import datetime
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    computed_field,
    field_validator,
    model_validator,
)

from trustgrid.identity.classifier import Confidence, confidence_of
from trustgrid.schemas.dataset import DatasetSummary
from trustgrid.schemas.user import Portal, Role


class ErrorResponse(BaseModel):
    """The error envelope returned for every non-2xx response."""

    code: str = Field(examples=["validation_error"])
    message: str
    details: Any | None = None
    request_id: str


class HealthResponse(BaseModel):
    status: Literal["ok"]
    version: str
    environment: Literal["dev", "test", "prod"]
    database: Literal["ok"]
    data_mode: Literal["demo", "real"] = Field(
        description="real when real-data mode is on: imported data only, no demo data"
    )


class LoginRequest(BaseModel):
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    portal: Portal | None = Field(
        default=None, description="The sign-in page used. Left out: any account may sign in"
    )


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_in: int = Field(description="Seconds until the access token expires")


class LoginResponse(BaseModel):
    """Tokens, or (for a user with MFA) a challenge to answer with a code at /auth/mfa/verify."""

    access_token: str | None = None
    refresh_token: str | None = None
    token_type: Literal["bearer"] | None = None  # noqa: S105
    expires_in: int | None = Field(
        default=None, description="Seconds until the access token (or the challenge) expires"
    )
    mfa_required: bool | None = Field(default=None, description="True when a code is still needed")
    challenge_token: str | None = Field(default=None, description="Send this with the code")


class MfaVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_token: str = Field(min_length=1, max_length=1024)
    code: str = Field(min_length=1, max_length=32, description="App code or recovery code")


class MfaCodeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=1, max_length=32)


class MfaSetupResponse(BaseModel):
    secret: str = Field(description="Shown once")
    otpauth_uri: str = Field(description="For a QR code; contains the secret. Shown once")
    recovery_codes: list[str] = Field(description="Each works once. Shown once")


class MfaEnabledResponse(BaseModel):
    mfa_enabled: Literal[True] = True


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(min_length=1, max_length=256, repr=False)
    new_password: str = Field(min_length=1, max_length=256, repr=False)


class SessionItem(BaseModel):
    id: str
    created_at: datetime
    current: bool = Field(description="The session making this request")


class SessionList(BaseModel):
    items: list[SessionItem]


class TemporaryPassword(BaseModel):
    temporary_password: str = Field(description="Shown once. The user must change it at sign-in")


class UserResponse(BaseModel):
    id: str
    email: str
    role: Role
    organization_id: str | None = Field(
        default=None, description="A customer's organization; empty for platform staff"
    )


class CurrentUserResponse(UserResponse):
    """The signed-in user with what the app needs to decide what to show."""

    organization_name: str | None = Field(
        default=None, description="A customer's organization name; empty for platform staff"
    )
    permissions: list[str] = Field(description="What the role may do, sorted")
    mfa_enabled: bool = False
    restriction: Literal["password_change", "mfa_enrolment"] | None = Field(
        default=None,
        description="Set when the user must finish something before using the rest of the app",
    )


class UserDetail(BaseModel):
    """An application user as an admin sees them. Never carries a password or hash."""

    id: str
    email: str
    role: Role
    organization_id: str | None = Field(
        default=None, description="The customer's organization; empty for staff"
    )
    active: bool
    mfa_enabled: bool = False
    must_change_password: bool = False
    locked: bool = Field(description="Locked out after too many failed sign-ins")
    sso_linked: bool = Field(default=False, description="Signs in through the identity provider")
    last_login_at: datetime | None = None
    created_at: datetime | None = None


class UserPage(BaseModel):
    items: list[UserDetail]
    total: int
    page: int
    page_size: int


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    role: Role
    password: str = Field(min_length=1, max_length=256, repr=False)
    organization_id: str | None = Field(
        default=None,
        max_length=36,
        description="Required for enterprise and customer, not allowed for staff",
    )
    must_change_password: bool = Field(
        default=False,
        description="Make the user choose their own password at first sign-in. Set it when the "
        "password was chosen or generated for them",
    )


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role | None = None
    active: bool | None = None
    organization_id: str | None = Field(default=None, max_length=36)

    @model_validator(mode="after")
    def _something_to_change(self) -> "UserUpdate":
        if (
            self.role is None
            and self.active is None
            and "organization_id" not in self.model_fields_set
        ):
            raise ValueError("Give role, active or organization_id")
        return self


class OrganizationResponse(BaseModel):
    id: str
    name: str
    active: bool
    identities: int = Field(description="How many identities the organization holds")
    created_at: datetime | None = None


class OrganizationPage(BaseModel):
    items: list[OrganizationResponse]
    total: int


class OrganizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=100)

    @field_validator("name")
    @classmethod
    def _trimmed(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("The name cannot be empty")
        return value


class OrganizationOnboard(OrganizationCreate):
    admin_email: str = Field(min_length=3, max_length=254)


class OrganizationOnboarded(BaseModel):
    organization: OrganizationResponse
    admin: UserDetail
    temporary_password: str = Field(description="Shown once; changed at the first sign-in")


class OrganizationOverviewRow(OrganizationResponse):
    enterprise_users: int
    customer_users: int
    events: int
    last_event_at: datetime | None = None
    collectors: int = Field(description="Collectors that are switched on")
    collectors_failing: int = Field(description="Of those, how many failed their last run")


class PlatformOverview(BaseModel):
    items: list[OrganizationOverviewRow]
    staff_users: int = Field(description="Active platform accounts (admin, analyst, ...)")


class OrganizationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=100)
    active: bool | None = None

    @field_validator("name")
    @classmethod
    def _trimmed(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("The name cannot be empty")
        return value

    @model_validator(mode="after")
    def _something_to_change(self) -> "OrganizationUpdate":
        if self.name is None and self.active is None:
            raise ValueError("Give a name or active")
        return self


class HygieneInfo(BaseModel):
    """Whether the account is unused, and why (IDN-03)."""

    status: Literal["active", "new", "stale", "never_used", "unknown", "disabled"] = Field(
        description="stale or never_used are flagged; unknown means no sign-in and no creation date"
    )
    flagged: bool
    severity: Literal["high", "medium"] | None = Field(
        description="high when the account looks privileged; only set when flagged"
    )
    days_inactive: int | None = Field(
        description="Days since the last sign-in, or since creation if it never signed in"
    )
    privileged_basis: str | None = Field(
        description="The kind of evidence for privilege; only assessed for a flagged account"
    )
    reason: str = Field(description="One sentence with the numbers; never quotes the account")


class IdentityListItem(BaseModel):
    """One row of the inventory list. raw_attributes are left out; see IdentityDetail."""

    id: str
    source: str
    external_id: str
    name: str
    identity_class: Literal["human", "machine", "ai_agent", "shadow"] | None
    enabled: bool
    last_login: datetime | None
    account_created: datetime | None = Field(description="When the source created the account")
    owner: str | None
    class_source: Literal["source", "rule"] | None = Field(
        description="source: the source system states the class; rule: our classifier decided it"
    )
    class_rule: str | None = Field(description="The rule that decided the class")
    class_reason: str | None = Field(description="Why, in one sentence; never quotes the account")
    synthetic: bool = Field(description="True for generated demo data, false for imported data")
    created_at: datetime | None
    updated_at: datetime | None
    hygiene: HygieneInfo
    risk_score: int | None = Field(
        default=None,
        description="0 to 100 from the findings of the identity checks (IDN-11); "
        "see /identities/{id}/risk",
    )
    risk_level: Literal["none", "low", "medium", "high", "critical"] | None = None

    @computed_field(description="How sure the rule is: high, medium or low")  # type: ignore[prop-decorator]
    @property
    def class_confidence(self) -> Confidence | None:
        return confidence_of(self.class_rule)


class IdentityDetail(IdentityListItem):
    raw_attributes: dict[str, Any] = Field(
        description="Every field from the source that is not a standard column, as received"
    )


class FindingItem(BaseModel):
    rule: str
    severity: Literal["critical", "high", "medium", "low"]
    reason: str = Field(description="One sentence with numbers; never quotes the account")
    count: int = Field(description="How many grants are behind this finding")


class GrantItem(BaseModel):
    permission: str
    scope: str = Field(description="What it applies to; empty if the source does not say")
    granted_at: datetime | None
    last_used: datetime | None
    usage_known: bool = Field(description="False: the source does not report use")
    status: Literal["used", "unused", "new", "unknown"]


class PermissionReport(BaseModel):
    """One identity's granted against used permissions (IDN-04)."""

    identity_id: str
    window_days: int = Field(description="Unused means not used for this many days or more")
    granted: int
    used: int
    unused: int
    new: int = Field(description="Never used, but granted less than the window ago")
    unknown: int = Field(description="The source does not report use; never counted as unused")
    usage_reported: bool
    excessive: bool = Field(description="True when there is any finding")
    severity: Literal["critical", "high", "medium", "low"] | None = Field(
        description="The worst finding"
    )
    findings: list[FindingItem]
    grants: list[GrantItem] = Field(description="One page, unused first")
    grants_total: int = Field(description="Grants matching the status filter, across all pages")
    page: int
    page_size: int


class PermissionSummaryResponse(BaseModel):
    window_days: int
    identities: int = Field(description="All identities, with or without grants")
    with_grants: int
    usage_reported: int = Field(description="Identities with at least one grant whose use is known")
    excessive: int = Field(description="Identities with any finding")
    percent_excessive: float | None = Field(
        description="excessive as a percent of identities with grants; null if none have grants"
    )
    by_severity: dict[str, int] = Field(description="Identities by their worst finding")
    by_class: dict[str, dict[str, int]]
    grants: dict[str, int]


class RoleFindingItem(BaseModel):
    role: str
    scope: str
    severity: Literal["high", "low", "info"] = Field(
        description="high: standing administrator role; low: on a disabled account; "
        "info: on an allowlisted break-glass account"
    )
    reason: str = Field(description="One sentence; never quotes the account")
    recommendation: str


class RoleItem(BaseModel):
    role: str
    scope: str
    granted_at: datetime | None
    expires_at: datetime | None = Field(description="Empty: the role never expires")
    last_used: datetime | None
    usage_known: bool
    state: Literal["standing", "time_bound", "expired", "not_admin"]


class RoleReport(BaseModel):
    """One identity's roles, and which administrator roles are standing (IDN-05)."""

    identity_id: str
    timebound_max_days: int = Field(
        description="An expiry further away than this is still standing"
    )
    admin_roles: int
    standing: int
    time_bound: int
    expired: int
    break_glass: bool
    severity: Literal["high", "low", "info"] | None = Field(description="The worst finding")
    findings: list[RoleFindingItem]
    roles: list[RoleItem] = Field(description="One page, standing first")
    roles_total: int = Field(description="Roles matching the state filter, across all pages")
    page: int
    page_size: int


class StandingAdminItem(BaseModel):
    identity_id: str
    name: str
    external_id: str
    source: str
    identity_class: Literal["human", "machine", "ai_agent", "shadow"] | None
    enabled: bool
    break_glass: bool
    severity: Literal["high", "low", "info"]
    findings: list[RoleFindingItem]


class StandingAdminPage(BaseModel):
    items: list[StandingAdminItem]
    total: int
    page: int
    page_size: int


class CredentialFindingItem(BaseModel):
    credential_id: str
    type: str
    severity: Literal["high", "medium", "low"] = Field(
        description="high: privileged identity; medium: any other; low: identity is disabled"
    )
    age_days: int
    reason: str = Field(description="One sentence; never quotes the identity")
    recommendation: str


class CredentialItem(BaseModel):
    credential_id: str
    type: str
    issued_at: datetime | None
    last_used: datetime | None
    usage_known: bool
    active: bool
    state: Literal["ok", "overdue", "inactive", "unknown", "not_checked"]
    age_days: int | None = Field(description="Empty when the age is unknown")
    limit_days: int


class CredentialReport(BaseModel):
    """One identity's credentials, judged against the rotation limit (IDN-06)."""

    identity_id: str
    privileged: bool
    privileged_basis: str | None = Field(description="The kind of evidence, never a name")
    limit_days: int = Field(description="The limit that applies to this identity")
    overdue: int
    severity: Literal["high", "medium", "low"] | None = Field(description="The worst finding")
    findings: list[CredentialFindingItem]
    credentials: list[CredentialItem] = Field(description="One page, overdue first")
    credentials_total: int = Field(description="Credentials matching the state filter")
    page: int
    page_size: int


class OverdueCredentialItem(BaseModel):
    identity_id: str
    name: str
    external_id: str
    source: str
    enabled: bool
    privileged: bool
    credential_id: str
    type: str
    severity: Literal["high", "medium", "low"]
    age_days: int
    limit_days: int
    reason: str
    recommendation: str


class OverdueCredentialPage(BaseModel):
    items: list[OverdueCredentialItem]
    total: int
    page: int
    page_size: int


MfaStateName = Literal[
    "phishing_resistant", "standard", "weak", "none", "unknown", "not_applicable"
]


class MfaFindingItem(BaseModel):
    rule: Literal["mfa.none", "mfa.weak", "mfa.admin_not_phishing_resistant"]
    severity: Literal["high", "medium", "low"]
    method: str | None = Field(description="The strongest method the identity has, if any")
    reason: str = Field(description="One sentence; never quotes the identity")
    recommendation: str


class MfaMethodItem(BaseModel):
    method: str
    active: bool
    strength: Literal["phishing_resistant", "standard", "weak"]


class MfaReport(BaseModel):
    """One identity's multi-factor methods and what is wrong with them (IDN-07)."""

    identity_id: str
    applicable: bool = Field(description="False for machines and AI agents, which cannot do MFA")
    state: MfaStateName = Field(description="That of the strongest active method; unknown: no data")
    best_method: str | None
    privileged: bool
    privileged_basis: str | None = Field(description="The kind of evidence, never a name")
    findings: list[MfaFindingItem]
    methods: list[MfaMethodItem] = Field(description="Strongest first")


class MfaGapItem(BaseModel):
    identity_id: str
    name: str
    external_id: str
    source: str
    enabled: bool
    privileged: bool
    rule: Literal["mfa.none", "mfa.weak", "mfa.admin_not_phishing_resistant"]
    severity: Literal["high", "medium", "low"]
    best_method: str | None
    reason: str
    recommendation: str


SharedRuleName = Literal["shared.generic_name", "shared.many_hosts"]


class SharedFindingItem(BaseModel):
    rule: SharedRuleName
    severity: Literal["high", "medium", "low"]
    reason: str
    recommendation: str
    evidence: dict[str, Any] = Field(description="What the finding is based on")


class SharedReport(BaseModel):
    identity_id: str
    applicable: bool = Field(description="False for machines and AI agents: never judged")
    flagged: bool
    host_data: bool = Field(
        description="Whether there were interactive sign-ins with a device to judge. When false "
        "the many-hosts check could not be made (unknown, not clear)"
    )
    host_data_ambiguous: bool = Field(
        description="The same login exists in more than one source, so events were not matched"
    )
    privileged: bool
    privileged_basis: str | None
    peak_hosts: int | None = Field(description="Most devices seen in one window, if any")
    findings: list[SharedFindingItem]


class SharedAccountItem(BaseModel):
    identity_id: str
    name: str
    external_id: str
    source: str
    enabled: bool
    privileged: bool
    rule: SharedRuleName
    severity: Literal["high", "medium", "low"]
    reason: str
    recommendation: str
    evidence: dict[str, Any]


class SharedAccountPage(BaseModel):
    items: list[SharedAccountItem]
    total: int
    page: int
    page_size: int


class SharedSummaryResponse(BaseModel):
    applicable: int = Field(
        description="Identities the checks apply to (not machines or AI agents)"
    )
    flagged: int = Field(description="Identities with at least one finding")
    by_rule: dict[str, int]
    by_severity: dict[str, int]
    with_host_data: int = Field(description="Applicable identities that have sign-ins to judge")
    host_data_percent: float | None = Field(
        description="Of applicable identities. Low means the many-hosts check saw little"
    )
    hosts_threshold: int
    window_hours: int
    lookback_days: int


OrphanRuleName = Literal["orphan.departed_active", "orphan.no_hr_match"]
OrphanSeverityName = Literal["critical", "high", "medium"]


class OrphanFindingItem(BaseModel):
    rule: OrphanRuleName
    severity: OrphanSeverityName
    reason: str
    recommendation: str
    evidence: dict[str, Any]


class OrphanPerson(BaseModel):
    """The roster record an account was matched to. No name: the account has its own."""

    employee_id: str
    status: Literal["active", "on_leave", "terminated"]
    end_date: datetime | None
    department: str | None


class OrphanReport(BaseModel):
    identity_id: str
    applicable: bool = Field(description="False for machines and AI agents: never judged")
    roster_loaded: bool = Field(description="False when the organization has no HR roster")
    matched: bool = Field(description="Some roster record names this account")
    ambiguous: bool = Field(description="Records that name it disagree about whether they left")
    flagged: bool
    privileged: bool
    privileged_basis: str | None
    person: OrphanPerson | None
    findings: list[OrphanFindingItem]


class OrphanedAccountItem(BaseModel):
    identity_id: str
    name: str
    external_id: str
    source: str
    enabled: bool
    privileged: bool
    department: str | None
    rule: OrphanRuleName
    severity: OrphanSeverityName
    reason: str
    recommendation: str
    evidence: dict[str, Any]


class OrphanedAccountPage(BaseModel):
    items: list[OrphanedAccountItem]
    total: int
    page: int
    page_size: int


class OrphanSummaryResponse(BaseModel):
    applicable: int = Field(description="Identities the check applies to (not machines or AI)")
    roster_loaded: bool
    roster_records: int
    matched: int = Field(description="Applicable identities some roster record names")
    ambiguous: int = Field(description="Matched, but the records disagree: not judged")
    flagged: int = Field(description="Identities with at least one finding")
    departed_enabled: int = Field(description="People who left whose account is still enabled")
    by_rule: dict[str, int]
    by_severity: dict[str, int]


class ReusedHolder(BaseModel):
    identity_id: str
    name: str
    external_id: str
    source: str
    environment: str | None


class ReusedCredentialItem(BaseModel):
    identity_id: str
    name: str
    external_id: str
    source: str
    privileged: bool
    credential_id: str
    type: str
    environment: str | None = Field(description="Null when the source does not say")
    rule: Literal["credential.reused_across_environments", "credential.reused_across_systems"]
    severity: Literal["critical", "high", "medium"]
    fingerprint: str = Field(description="The first 12 characters of the hash, never more")
    reason: str
    recommendation: str
    shared_with: list[ReusedHolder] = Field(description="The other holders (at most 10)")


class ReusedCredentialPage(BaseModel):
    items: list[ReusedCredentialItem]
    total: int
    page: int
    page_size: int


class ReuseSummaryResponse(BaseModel):
    fingerprints_loaded: bool = Field(
        description="False: no credential has a fingerprint, so none were compared"
    )
    fingerprinted: int = Field(description="Credentials that have a fingerprint")
    groups: int = Field(description="Secrets held more than once")
    identities_affected: int
    by_rule: dict[str, int]
    by_severity: dict[str, int]


class CorrelationAccount(BaseModel):
    identity_id: str
    source: str
    external_id: str
    name: str
    enabled: bool


class CorrelationLinkItem(BaseModel):
    a: str = Field(description="Identity id")
    b: str = Field(description="Identity id")
    method: Literal["exact_email", "confirmed", "name_match"]
    confidence: float = Field(description="0 to 1; 1.0 for an exact email or a confirmation")
    reason: str


class CorrelatedPerson(BaseModel):
    id: str
    name: str
    accounts: list[CorrelationAccount]
    sources: list[str]
    links: list[CorrelationLinkItem]
    mixed_status: bool = Field(description="Enabled in one directory and switched off in another")


class CorrelatedPersonPage(BaseModel):
    items: list[CorrelatedPerson]
    total: int
    page: int
    page_size: int


class CorrelationCandidate(BaseModel):
    a: CorrelationAccount
    b: CorrelationAccount
    method: Literal["exact_email", "confirmed", "name_match"]
    confidence: float
    reason: str


class CorrelationCandidatePage(BaseModel):
    items: list[CorrelationCandidate]
    total: int
    page: int
    page_size: int


class CorrelationSummaryResponse(BaseModel):
    accounts: int = Field(description="People's accounts compared (not machines or AI agents)")
    sources: int
    people: int = Field(description="Distinct people after linking")
    people_in_several_directories: int
    accounts_linked: int = Field(description="Accounts that belong to a person with 2 or more")
    candidates: int = Field(description="Proposed links waiting for an analyst")
    mixed_status: int
    linked_decisions: int
    unlinked_decisions: int
    candidate_threshold: float


class CorrelationDecisionRequest(BaseModel):
    identity_id: str = Field(min_length=1, max_length=36)
    others: list[str] = Field(min_length=1, max_length=50)
    decision: Literal["linked", "unlinked"]


class CorrelationForgetRequest(BaseModel):
    identity_id: str = Field(min_length=1, max_length=36)
    others: list[str] = Field(min_length=1, max_length=50)


class CorrelationDecisionResponse(BaseModel):
    saved: int = Field(description="Pairs recorded (or taken back)")


class RosterDeleteResponse(BaseModel):
    deleted: int


IntegrationKind = Literal[
    "oauth_app", "api_key", "service_principal", "connector", "webhook", "other"
]
ScopeRisk = Literal["unknown", "low", "medium", "high", "critical"]
ScopeCategory = Literal[
    "profile", "offline", "calendar", "data", "chat", "mail", "files", "code", "directory",
    "cloud", "full_access", "other",
]  # fmt: skip


class IntegrationScopeItem(BaseModel):
    raw: str = Field(description="The scope as the source named it")
    category: ScopeCategory = Field(description="What it touches, in common terms")
    access: Literal["read", "write", "admin"] | None = Field(
        description="Null when the scope is not recognised"
    )
    risk: ScopeRisk = Field(description="unknown is a scope we do not recognise, never low")
    summary: str = Field(description="What it allows, in words")


class IntegrationItem(BaseModel):
    id: str
    source: str
    external_id: str
    vendor: str
    name: str
    kind: IntegrationKind
    owner: str | None = Field(description="Null when no owner is recorded")
    granted_by: str | None
    granted_at: datetime | None
    last_used: datetime | None = Field(
        description="With usage_known, null means it was never used; without, it is not reported"
    )
    usage_known: bool
    enabled: bool
    scope_count: int
    risk: ScopeRisk = Field(description="The highest risk among the scopes we recognise")
    unrecognised_scopes: int
    finding_count: int = Field(description="Findings on it; zero when it is switched off")
    worst_severity: Literal["critical", "high", "medium"] | None = Field(
        description="Null when there are no findings"
    )


IntegrationRuleName = Literal[
    "integration.no_owner",
    "integration.owner_departed",
    "integration.dormant",
    "integration.high_risk_scope",
    "integration.over_scoped",
]


class IntegrationFindingItem(BaseModel):
    rule: IntegrationRuleName
    severity: Literal["critical", "high", "medium"]
    reason: str
    recommendation: str
    evidence: dict[str, Any]


class IntegrationDetail(IntegrationItem):
    scopes: list[IntegrationScopeItem]
    observed_scopes: list[IntegrationScopeItem] | None = Field(
        description="Scopes seen in use; null when the source does not report it"
    )
    users: list[str] = Field(description="Accounts that authorised it")
    can_create: list[str] = Field(description="Integrations it can create")
    ownership: Literal["none", "departed", "ok", "unverified", "not_judged"]
    activity: Literal["dormant", "active", "not_yet_used", "not_reported", "not_judged"]
    findings: list[IntegrationFindingItem]


class IntegrationFindingRow(IntegrationFindingItem):
    integration_id: str
    name: str
    vendor: str
    source: str
    owner: str | None


class IntegrationFindingPage(BaseModel):
    items: list[IntegrationFindingRow]
    total: int
    page: int
    page_size: int


class IntegrationPage(BaseModel):
    items: list[IntegrationItem]
    total: int
    page: int
    page_size: int


class IntegrationSummaryResponse(BaseModel):
    total: int
    enabled: int
    vendors: int
    by_risk: dict[str, int]
    by_kind: dict[str, int]
    scopes_total: int
    scopes_unrecognised: int
    owner_recorded: int = Field(description="Integrations that name an owner")
    usage_reported: int = Field(description="Integrations whose source reports when they were used")
    flagged: int = Field(description="Integrations with at least one finding")
    findings_by_rule: dict[str, int]
    roster_loaded: bool = Field(
        description="False: no HR roster, so owners who left cannot be found (not 'none have')"
    )


class TrustMapNode(BaseModel):
    key: str
    type: Literal["owner", "integration", "data"]
    label: str
    organization: str = Field(description="The organization it belongs to")
    risk: ScopeRisk | None = Field(description="Integrations only: the highest scope risk")
    ownership: Literal["none", "departed", "ok", "unverified", "not_judged"] | None = Field(
        description="Owners and integrations: none (no owner), departed, ok or unverified"
    )
    severity: Literal["critical", "high", "medium"] | None = Field(
        description="Integrations only: the worst finding"
    )
    integration_id: str | None = Field(description="Integrations only")


class TrustMapEdge(BaseModel):
    source: str
    target: str
    kind: Literal["owns", "reaches", "creates"]
    access: Literal["read", "write", "admin"] | None = Field(description="reaches only")


class TrustMapResponse(BaseModel):
    nodes: list[TrustMapNode]
    edges: list[TrustMapEdge]
    truncated: bool = Field(description="Some integrations were left out: the riskiest are kept")
    total_integrations: int = Field(description="Integrations that match, before the limit")
    shown_integrations: int


class BlastIntegration(BaseModel):
    id: str
    name: str
    vendor: str
    source: str
    via: str | None = Field(description="The integration that can create it; null at the start")
    depth: int


class BlastData(BaseModel):
    category: ScopeCategory
    access: Literal["read", "write", "admin"]


class BlastOrganization(BaseModel):
    organization_id: str
    organization: str
    integrations: list[BlastIntegration]
    data: list[BlastData]
    systems: list[str]
    users: list[str]
    organization_wide: bool
    organization_wide_scopes: list[str]
    identities_in_organization: int = Field(description="People (not machines) in the organization")
    unrecognised_scopes: int
    risk: ScopeRisk


class BlastRadiusResponse(BaseModel):
    found: bool
    message: str | None
    organizations: list[BlastOrganization]


PathStatus = Literal["admin", "path", "none", "too_long", "unknown"]


class PathNodeItem(BaseModel):
    key: str
    type: Literal["identity", "group", "role", "permission", "admin"]
    label: str
    target: bool = Field(description="A way into administrator access")


class PathEdgeItem(BaseModel):
    source: str
    target: str
    kind: Literal["member_of", "has_role", "has_permission", "grants", "escalates"]


class EscalationReport(BaseModel):
    identity_id: str
    status: PathStatus = Field(
        description=(
            "admin: holds administrator access itself (one step). path: can reach it. none: "
            "has roles, permissions or groups and none leads there. too_long: a path exists but "
            "is longer than max_depth. unknown: no roles, permissions or groups are known"
        )
    )
    length: int | None = Field(description="Steps to administrator access")
    nodes: list[PathNodeItem]
    edges: list[PathEdgeItem]
    steps: list[str] = Field(description="The path in words, one line per step")
    depth_limited: bool
    max_depth: int


class EscalationItem(BaseModel):
    identity_id: str
    name: str
    external_id: str
    source: str
    enabled: bool
    status: Literal["admin", "path"]
    length: int
    via: str = Field(description="The first group, role or permission the path goes through")
    summary: str = Field(description="The whole path, node by node")


class EscalationPage(BaseModel):
    items: list[EscalationItem]
    total: int
    page: int
    page_size: int


class EscalationSummaryResponse(BaseModel):
    identities: int
    with_path: int = Field(description="Not administrators, but can become one")
    already_admin: int = Field(description="Hold administrator access themselves")
    no_path: int
    too_long: int = Field(description="A path exists but is longer than max_depth")
    unknown: int = Field(description="No roles, permissions or groups known: not a clean bill")
    shortest: int | None = Field(description="Steps of the shortest escalation path")
    longest: int | None
    links_loaded: bool = Field(description="False when no group, group-role or role data exists")
    max_depth: int
    graph_nodes: int
    graph_edges: int


class PrivilegeGraphResponse(BaseModel):
    nodes: list[PathNodeItem]
    edges: list[PathEdgeItem]
    truncated: bool = Field(description="Some paths were left out to keep the picture readable")
    total_paths: int
    shown_paths: int
    total_nodes: int = Field(description="Nodes on all paths, shown or not")
    max_nodes: int
    max_depth: int


class MfaGapPage(BaseModel):
    items: list[MfaGapItem]
    total: int
    page: int
    page_size: int


class MfaSummaryResponse(BaseModel):
    """MFA coverage over the identities it applies to: enabled, not a machine or AI agent."""

    applicable: int
    known: int = Field(description="Applicable identities the source reports MFA data for")
    unknown: int = Field(description="Applicable identities with no MFA data at all")
    with_mfa: int
    without_mfa: int
    coverage_percent: float | None = Field(description="with_mfa of known; empty if none known")
    reported_percent: float | None = Field(description="known of applicable")
    by_method: dict[str, int] = Field(description="Identities by their strongest method")
    by_strength: dict[str, int]


class IdentityPage(BaseModel):
    items: list[IdentityListItem]
    total: int = Field(description="How many identities match the filters, across all pages")
    page: int
    page_size: int


class DatasetList(BaseModel):
    items: list[DatasetSummary]


class ClassifyResponse(BaseModel):
    examined: int = Field(description="Identities whose class the source did not state")
    changed: int = Field(description="How many of them got a different result")
    by_class: dict[str, int] = Field(description="Results by class; unclassified means no evidence")


RiskLevelName = Literal["none", "low", "medium", "high", "critical"]
RiskCategoryName = Literal[
    "stale", "permissions", "roles", "credentials", "mfa", "shared", "orphaned"
]


class RiskContributionItem(BaseModel):
    category: RiskCategoryName = Field(description="The check the finding came from")
    rule: str
    severity: Literal["high", "medium", "low", "info"]
    reason: str = Field(description="The same sentence the check itself gives")
    weight: int = Field(
        description="The share of risk, in percent, a high finding of this check is worth"
    )
    points: float = Field(description="How much of the score this check explains")
    findings: int = Field(description="How many findings the check had; only the worst is scored")


class RiskReport(BaseModel):
    identity_id: str
    score: int = Field(ge=0, le=100)
    level: RiskLevelName
    contributions: list[RiskContributionItem] = Field(description="Biggest first")
    no_data: list[RiskCategoryName] = Field(
        description="Checks with nothing to judge this identity on: unknown, never good or bad"
    )
    weights: dict[str, int] = Field(description="The weights in force (TRUSTGRID_RISK_WEIGHTS)")
    computed_at: datetime | None = Field(default=None, description="When the score was calculated")
    age_seconds: int | None = Field(
        default=None, ge=0, description="Seconds since the stored score was calculated"
    )
    stale: bool = Field(
        default=False,
        description="True when newer data arrived and a background recalculation is pending",
    )


class RiskItem(BaseModel):
    identity_id: str
    name: str
    external_id: str
    source: str
    identity_class: Literal["human", "machine", "ai_agent", "shadow"] | None
    enabled: bool
    score: int = Field(ge=0, le=100)
    level: RiskLevelName
    top_category: RiskCategoryName | None = Field(description="The check that explains most")
    top_reason: str | None


class RiskPage(BaseModel):
    items: list[RiskItem]
    total: int
    page: int
    page_size: int
    computed_at: datetime | None = Field(
        default=None, description="When the stored scores were calculated"
    )
    age_seconds: int | None = Field(
        default=None, ge=0, description="Seconds since the stored scores were calculated"
    )
    stale: bool = Field(
        default=False,
        description="True when newer data arrived and a background recalculation is pending",
    )


class RiskSummaryResponse(BaseModel):
    identities: int
    score: int | None = Field(
        description="The mean score of all identities; none for an empty estate"
    )
    by_level: dict[str, int]
    at_risk: int = Field(description="Identities at medium or worse")
    at_risk_percent: float | None
    by_category: dict[str, int] = Field(
        description="How many identities each check has a finding on"
    )
    weights: dict[str, int]
    computed_at: datetime | None = Field(
        default=None, description="When the stored summary was calculated"
    )
    age_seconds: int | None = Field(
        default=None, ge=0, description="Seconds since the stored summary was calculated"
    )
    stale: bool = Field(
        default=False,
        description="True when newer data arrived and a background recalculation is pending",
    )


class AuditActorOut(BaseModel):
    id: str | None = Field(description="The user; none for the system itself")
    email: str | None
    role: str = Field(description="The role at the time, or `system`")


class AuditEntryOut(BaseModel):
    seq: int = Field(description="Position in the log; never reused")
    id: str
    occurred_at: datetime
    organization_id: str | None
    actor: AuditActorOut
    action: str = Field(description="What was done, such as `user.updated`")
    target_type: str | None
    target_id: str | None
    before: dict[str, Any] | None = Field(description="The values changed, as they were")
    after: dict[str, Any] | None = Field(description="The values changed, as they are now")
    request_id: str | None = Field(description="Matches X-Request-ID and the logs")


class AuditPage(BaseModel):
    items: list[AuditEntryOut]
    total: int
    page: int
    page_size: int


class AuditProblemOut(BaseModel):
    seq: int
    kind: Literal["changed", "missing_before"]


class AuditVerifyResponse(BaseModel):
    ok: bool
    checked: int
    head: str = Field(
        description="One digest over every entry. Keep it: if it later differs for the same "
        "count, or the count falls, entries were cut off the end."
    )
    problems: list[AuditProblemOut]


class ParserOut(BaseModel):
    name: str = Field(description="Send this as `parser` when you ingest")
    source_type: str
    description: str


class QuarantineOut(BaseModel):
    id: str
    quarantined_at: datetime
    parser: str
    source_id: str
    line: int = Field(description="Position in the file")
    reason: str = Field(description="A short code: bad_timestamp, missing_actor, not_json, ...")
    field: str | None = Field(description="Which field, never its value")
    record: str | dict[str, Any] | None = Field(
        description="The original record, if one was kept (a line that would not parse has none)"
    )
    synthetic: bool


class QuarantinePage(BaseModel):
    items: list[QuarantineOut]
    total: int
    page: int
    page_size: int
    reasons: dict[str, int] = Field(description="Count of every quarantined record by reason")


class RuleProblemOut(BaseModel):
    line: int = Field(description="Line of the YAML (0 if it is not about one line)")
    path: str = Field(description="Where in the rule, e.g. steps.1.match")
    message: str


class RuleOut(BaseModel):
    id: str
    name: str
    description: str
    technique: str
    detection_id: str = Field(description="Row in the detection list, e.g. DR-007")
    severity: str
    type: str = Field(description="threshold, sequence, baseline, first_seen or composite")
    enabled: bool = Field(description="Whether it runs now")
    default_enabled: bool = Field(description="What the rule file says")
    source: str = Field(description="builtin, or custom for a file of your own")
    file: str
    version: str = Field(description="Changes whenever the rule file changes")
    params: dict[str, Any] = Field(description="The numbers an admin can tune, as they are now")
    defaults: dict[str, Any] = Field(description="The same numbers as the rule file gives them")
    tuned: bool
    problem: str | None = Field(description="Why a saved change was ignored, if it was")


class RuleFileProblemOut(BaseModel):
    file: str
    source: str
    errors: list[RuleProblemOut]
    still_using_previous: bool = Field(
        description="The last good version of this file is still the one in force"
    )


class RuleList(BaseModel):
    items: list[RuleOut]
    problems: list[RuleFileProblemOut]


class RuleValidateRequest(BaseModel):
    yaml: str = Field(max_length=65536, description="The rule, as YAML text")


class RuleSummaryOut(BaseModel):
    id: str
    name: str
    type: str
    severity: str
    technique: str


class RuleValidateResponse(BaseModel):
    valid: bool
    errors: list[RuleProblemOut]
    rule: RuleSummaryOut | None = None


class RulePatch(BaseModel):
    enabled: bool | None = Field(default=None, description="Turn the rule on or off")
    params: dict[str, int | float | str] | None = Field(
        default=None, description="Numbers to tune: threshold, window, sigma, min_count, ..."
    )
    reset: bool = Field(default=False, description="Remove every change and use the rule file")


class AlertOut(BaseModel):
    rule_id: str
    rule_name: str
    rule_version: str
    organization_id: str
    severity: str
    technique: str
    entity: str = Field(description="Who or what it is about, by the field the rule groups on")
    fired_at: datetime
    first_seen: datetime
    last_seen: datetime
    count: int = Field(description="Events in the episode")
    event_ids: list[str] = Field(description="Some of them (at most 25)")
    message: str
    evidence: dict[str, Any]


class RuleAlerts(BaseModel):
    rule_id: str
    enabled: bool
    since: datetime
    until: datetime
    scanned_events: int
    truncated: bool = Field(description="Older events were left out: more than the limit")
    alerts: list[AlertOut]


class TimelineAlias(BaseModel):
    identity_id: str
    source: str
    login: str = Field(description="The login the events are matched on")
    name: str
    via: str = Field(description="self: the identity asked for; link: a linked account")


class TimelineEntry(BaseModel):
    id: str
    ts: datetime
    source_type: str = Field(description="idp, cloud, saas, endpoint, proxy, hypervisor, ...")
    source_id: str = Field(description="Which connection or file it came from")
    surface: str
    action: str
    outcome: str
    actor_id: str
    actor_name: str | None
    actor_type: str
    target_type: str | None
    target_id: str | None
    src_ip: str | None
    device_id: str | None
    session_id: str | None
    geo: dict[str, Any] | None
    synthetic: bool = Field(description="Demo data")


class Timeline(BaseModel):
    entity: str = Field(description="What was asked for")
    entity_type: str = Field(description="identity, user, device or ip, as resolved")
    label: str
    identity_id: str | None
    aliases: list[TimelineAlias] = Field(
        description="The accounts whose logins were searched, for an identity"
    )
    logins: list[str] = Field(description="The names matched (logins, device or address)")
    excluded_logins: list[str] = Field(
        description="Logins also held by someone else: their events are not attributed"
    )
    items: list[TimelineEntry]
    total: int = Field(description="Events matching, over all pages")
    page: int
    page_size: int
    by_source: dict[str, int] = Field(
        description="Events per source type, before the sources filter"
    )


class JobOut(BaseModel):
    """A durable background job processed out-of-process (PLT-09)."""

    id: str
    kind: str
    status: Literal["queued", "running", "done", "failed"]
    idempotency_key: str | None
    result: dict[str, Any] | None
    error: str | None
    attempts: int
    max_attempts: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    updated_at: datetime


class JobPage(BaseModel):
    items: list[JobOut]
    total: int
    page: int
    page_size: int


class KeyMetadataOut(BaseModel):
    """Metadata of a managed encryption key — never exposes raw or wrapped key bytes (FND-21)."""

    id: str
    version: int
    purpose: Literal["secrets", "backups"]
    status: Literal["active", "decrypt_only", "retired"]
    provider: str
    kek_ref: str
    created_at: datetime
    rotated_at: datetime | None
    created_by: str | None


class KeyListResponse(BaseModel):
    provider: str
    active_kek_ref: str
    items: list[KeyMetadataOut]


class KeyRotateRequest(BaseModel):
    purpose: Literal["secrets", "backups"] = "secrets"
    reencrypt: bool = True


class KeyRotateResponse(BaseModel):
    purpose: Literal["secrets", "backups"]
    previous_version: int | None
    new_version: int
    provider: str
    kek_ref: str
    mfa_reencrypted: int
    collectors_reencrypted: int
    live_connections_reencrypted: int


class KeyRewrapResponse(BaseModel):
    provider: str
    kek_ref: str
    keys_rewrapped: int


class BackupRunRequest(BaseModel):
    """Options for triggering a managed backup (PLT-08)."""

    model_config = ConfigDict(extra="forbid")
    encrypt: bool | None = None
    test_restore: bool | None = None


class BackupRunOut(BaseModel):
    """Status and verification metadata of a managed backup run (PLT-08)."""

    id: str
    archive_name: str
    encrypted: bool
    key_version: int | None
    size_bytes: int
    sha256: str
    dialect: str
    alembic_revision: str | None
    total_rows: int
    status: str
    error: str | None
    restore_tested: bool
    restore_tested_at: datetime | None
    restore_status: str | None
    restore_error: str | None
    created_by: str | None
    created_at: datetime


class BackupListResponse(BaseModel):
    schedule_hours: int
    keep_count: int
    encrypt_default: bool
    items: list[BackupRunOut]


class OrganizationPolicyUpdate(BaseModel):
    """Per-organization access policy update (FND-24)."""

    model_config = ConfigDict(extra="forbid")
    ip_allowlist: list[str] = Field(
        default_factory=list,
        description="Allowed IPv4/IPv6 addresses or CIDR blocks; empty allows any address",
    )
    session_max_hours: int | None = Field(default=None, ge=1, le=720)
    access_token_minutes: int | None = Field(default=None, ge=5, le=60)
    require_mfa: bool = False


class OrganizationPolicyResponse(BaseModel):
    """Per-organization access policy (FND-24)."""

    organization_id: str
    ip_allowlist: list[str]
    session_max_hours: int | None
    access_token_minutes: int | None
    require_mfa: bool
    updated_by: str | None
    updated_at: datetime | None


class AuditExportTargetCreate(BaseModel):
    """Create a SIEM destination for audit log export (FND-25)."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    kind: Literal["webhook", "jsonl_file"] = "webhook"
    url: str = Field(min_length=1, max_length=512)
    signing_secret: str | None = Field(default=None, min_length=8, max_length=256)
    format: Literal["json", "cef"] = "json"
    enabled: bool = True


class AuditExportTargetUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=120)
    url: str | None = Field(default=None, min_length=1, max_length=512)
    signing_secret: str | None = Field(default=None, min_length=8, max_length=256)
    format: Literal["json", "cef"] | None = None
    enabled: bool | None = None


class AuditExportTargetOut(BaseModel):
    id: str
    organization_id: str
    name: str
    kind: Literal["webhook", "jsonl_file"]
    url: str
    has_signing_key: bool
    format: Literal["json", "cef"]
    enabled: bool
    last_seq: int
    last_exported_at: datetime | None
    last_error: str | None
    created_by: str | None
    created_at: datetime
    updated_at: datetime


class AuditExportTargetList(BaseModel):
    items: list[AuditExportTargetOut]


class AuditExportRunResponse(BaseModel):
    target_id: str
    status: Literal["delivered", "noop", "failed"]
    exported: int
    last_seq: int
    error: str | None = None


class RetentionPolicyUpdate(BaseModel):
    """Per-organization data retention windows in days (FND-26). None keeps indefinitely."""

    model_config = ConfigDict(extra="forbid")
    events_days: int | None = Field(default=None, ge=7, le=3650)
    alerts_days: int | None = Field(default=None, ge=7, le=3650)
    incidents_days: int | None = Field(default=None, ge=7, le=3650)
    quarantine_days: int | None = Field(default=None, ge=7, le=3650)
    jobs_days: int | None = Field(default=None, ge=7, le=3650)
    enabled: bool = False


class RetentionPolicyResponse(BaseModel):
    organization_id: str
    events_days: int | None
    alerts_days: int | None
    incidents_days: int | None
    quarantine_days: int | None
    jobs_days: int | None
    enabled: bool
    last_run_at: datetime | None
    last_deleted: dict[str, int] | None
    updated_by: str | None
    updated_at: datetime | None


class RetentionRunResponse(BaseModel):
    organization_id: str
    events_deleted: int
    alerts_deleted: int
    incidents_deleted: int
    quarantine_deleted: int
    jobs_deleted: int
    raw_logs_deleted: int = 0
    total_deleted: int
    ran_at: datetime


class PasskeyOut(BaseModel):
    """Metadata of a registered FIDO2/WebAuthn passkey (FND-23)."""

    id: str
    credential_id: str
    name: str
    algorithm: int
    sign_count: int
    aaguid: str | None
    transports: list[str]
    created_at: datetime
    last_used_at: datetime | None


class PasskeyListResponse(BaseModel):
    items: list[PasskeyOut]


class PasskeyRegisterVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(default="Passkey", min_length=1, max_length=120)
    credential_id: str = Field(min_length=1, max_length=512)
    public_key_pem: str = Field(min_length=32, max_length=2048)
    algorithm: int = -7
    client_data_json: str = Field(min_length=1, max_length=4096)
    authenticator_data: str = Field(min_length=1, max_length=4096)
    transports: list[str] = Field(default_factory=list)


class PasskeyLoginOptionsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str | None = Field(default=None, max_length=254)


class PasskeyLoginVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    credential_id: str = Field(min_length=1, max_length=512)
    client_data_json: str = Field(min_length=1, max_length=4096)
    authenticator_data: str = Field(min_length=1, max_length=4096)
    signature: str = Field(min_length=1, max_length=2048)
    portal: Portal | None = None


class SamlProviderUpdate(BaseModel):
    """Per-organization SAML 2.0 Identity Provider configuration (FND-22)."""

    model_config = ConfigDict(extra="forbid")
    entity_id: str = Field(min_length=1, max_length=512)
    sso_url: str = Field(min_length=1, max_length=512)
    idp_cert_pem: str = Field(min_length=32, max_length=4096)
    sp_entity_id: str = Field(min_length=1, max_length=512)
    acs_url: str = Field(min_length=1, max_length=512)
    attribute_email: str = Field(default="email", min_length=1, max_length=120)
    attribute_groups: str = Field(default="groups", min_length=1, max_length=120)
    role_map: dict[str, str] = Field(default_factory=dict)
    enabled: bool = True


class SamlProviderResponse(BaseModel):
    id: str
    organization_id: str
    entity_id: str
    sso_url: str
    sp_entity_id: str
    acs_url: str
    attribute_email: str
    attribute_groups: str
    role_map: dict[str, str]
    enabled: bool
    has_certificate: bool
    created_at: datetime
    updated_at: datetime


class SamlAcsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    saml_response: str = Field(min_length=1, max_length=350_000)


class SamlStartResponse(BaseModel):
    redirect_url: str


class ScimTokenCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)


class ScimTokenOut(BaseModel):
    id: str
    organization_id: str
    name: str
    enabled: bool
    last_used_at: datetime | None
    created_by: str | None
    created_at: datetime


class ScimTokenCreatedResponse(ScimTokenOut):
    token: str = Field(description="Shown once on creation; store securely in your IdP")


class ScimTokenListResponse(BaseModel):
    items: list[ScimTokenOut]


class ScimPatchRequest(BaseModel):
    schemas: list[str] = Field(default_factory=list)
    Operations: list[dict[str, Any]] = Field(default_factory=list)


class HealthAlertOut(BaseModel):
    """One active operational self-health alert (PLT-12)."""

    code: str
    severity: Literal["warning", "critical"]
    title: str
    detail: str
    value: float
    threshold: float


class MonitoringAlertsResponse(BaseModel):
    status: Literal["ok", "warning", "critical"]
    checked_at: datetime
    db_up: bool
    collectors_failing: int
    last_backup_age_seconds: float | None
    last_backup_restore_ok: bool | None
    alerts: list[HealthAlertOut]


class ApiKeyCreateRequest(BaseModel):
    """Create a scoped, expiring API key (FND-27)."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    scopes: list[str] = Field(min_length=1, max_length=16)
    expires_in_days: int = Field(default=90, ge=1, le=365)
    allowed_sources: list[str] = Field(default_factory=list, max_length=50)
    ip_allowlist: list[str] = Field(default_factory=list, max_length=100)


class ApiKeyRotateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


class ApiKeyOut(BaseModel):
    id: str
    organization_id: str
    name: str
    prefix: str
    scopes: list[str]
    allowed_sources: list[str]
    ip_allowlist: list[str]
    expires_at: datetime
    revoked_at: datetime | None
    last_used_at: datetime | None
    use_count: int
    created_by: str | None
    created_at: datetime


class ApiKeyCreatedResponse(ApiKeyOut):
    api_key: str = Field(description="Shown once on creation; store securely in your integration")


class ApiKeyListResponse(BaseModel):
    items: list[ApiKeyOut]


class ApiKeyVerifyResponse(BaseModel):
    key_id: str
    organization_id: str
    name: str
    prefix: str
    scopes: list[str]
    allowed_sources: list[str]
    expires_at: datetime


class LogPushResponse(BaseModel):
    """Result of an HTTPS log-shipper batch push (TEL-19)."""

    status: Literal["accepted", "queued"]
    mode: Literal["sync", "async"]
    organization_id: str
    parser: str
    source_id: str
    received: int
    accepted: int
    duplicates: int
    quarantined: int
    job_id: str | None = None
    raw_object_key: str | None = None


class RawLogObjectOut(BaseModel):
    """Metadata of an archived raw log batch in object storage (PLT-15)."""

    id: str
    organization_id: str
    source_id: str
    parser: str
    object_key: str
    backend: str
    bucket: str | None
    encrypted: bool
    key_version: int | None
    raw_bytes: int
    stored_bytes: int
    sha256: str
    created_by: str | None
    created_at: datetime


class RawLogObjectList(BaseModel):
    items: list[RawLogObjectOut]


class EventStoreStatusResponse(BaseModel):
    """Active event store backend and database-level tenant isolation mode (TEL-18)."""

    backend: Literal["sql", "clickhouse"]
    dialect: str
    database: str | None
    tenant_isolation: Literal["clickhouse_row_policy", "postgresql_rls", "session_scope"]
    healthy: bool


class QueueStatusResponse(BaseModel):
    """Active background job queue backend status (PLT-09, PLT-16)."""

    backend: Literal["db", "kafka"]
    topic_prefix: str | None
    consumer_group: str | None
    healthy: bool
