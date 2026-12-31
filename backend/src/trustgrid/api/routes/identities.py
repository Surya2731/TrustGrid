"""The identity inventory (IDN-01): one list of every account from every imported source.

Any signed-in role may read it. List rows leave out raw_attributes (which can be large); the
detail view has them. /identities/summary and /identities/paths arrive with later features and
must be declared before the {identity_id} route when they do.
"""

from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from itertools import groupby
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from starlette.concurrency import run_in_threadpool

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import (
    ClassifyResponse,
    CredentialFindingItem,
    CredentialItem,
    CredentialReport,
    ErrorResponse,
    FindingItem,
    GrantItem,
    IdentityDetail,
    IdentityListItem,
    IdentityPage,
    MfaFindingItem,
    MfaGapItem,
    MfaGapPage,
    MfaMethodItem,
    MfaReport,
    MfaSummaryResponse,
    OverdueCredentialItem,
    OverdueCredentialPage,
    PermissionReport,
    PermissionSummaryResponse,
    RoleFindingItem,
    RoleItem,
    RoleReport,
    StandingAdminItem,
    StandingAdminPage,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import NotFoundError
from trustgrid.db.repositories import (
    CredentialRepository,
    GrantRepository,
    IdentityRepository,
    MfaRepository,
    RoleRepository,
)
from trustgrid.identity.credentials import CredentialFinding, analyze_credentials
from trustgrid.identity.hygiene import Hygiene, evaluate
from trustgrid.identity.mfa import analyze_mfa, summarize_coverage
from trustgrid.identity.permission_summary import summarize
from trustgrid.identity.permissions import analyze
from trustgrid.identity.privilege import AccountView, privileged_bases
from trustgrid.identity.risk import RiskScore
from trustgrid.identity.risk_service import RiskService
from trustgrid.identity.service import ClassificationService
from trustgrid.identity.standing_admin import analyze_roles, is_break_glass
from trustgrid.schemas.credential import CredentialType
from trustgrid.schemas.identity import Identity
from trustgrid.schemas.mfa import METHOD_ORDER, MFA_EXEMPT_CLASSES

router = APIRouter(prefix="/identities", tags=["identities"])
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_READ))]
Analyst = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_CLASSIFY))]


def _present(identity: Identity, hygiene: Hygiene, risk: RiskScore) -> dict[str, Any]:
    """The identity as the API shows it. A class stated by the source system has no stored rule,
    so it is described here. Hygiene (IDN-03) and the risk score (IDN-11) are judged now, never
    stored."""
    data = identity.model_dump()
    data["hygiene"] = asdict(hygiene)
    data["risk_score"] = risk.score
    data["risk_level"] = risk.level
    if data["class_source"] == "source":
        data["class_rule"] = "source.stated"
        data["class_reason"] = "The source system states this class"
    return data


_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"}
}


@router.get(
    "",
    summary="List identities with filters",
    operation_id="list_identities",
    response_model=IdentityPage,
    responses=_AUTH_ERRORS,
)
def list_identities(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    identity_class: Annotated[
        Literal["human", "machine", "ai_agent", "shadow", "unclassified"] | None,
        Query(alias="class", description="Kind of identity; unclassified means not yet classified"),
    ] = None,
    source: Annotated[str | None, Query(max_length=64, description="Source tag, e.g. ad")] = None,
    enabled: Annotated[bool | None, Query(description="Only enabled or only disabled")] = None,
    search: Annotated[
        str | None,
        Query(
            max_length=100,
            pattern=r"^[^\x00-\x1f\x7f]*$",
            description="Text in the name, external id or owner (any case); no control characters",
        ),
    ] = None,
    stale: Annotated[
        bool | None,
        Query(
            description=(
                "true: only accounts flagged as unused for the stale limit (privileged first, "
                "then longest idle); false: all others"
            )
        ),
    ] = None,
    sort: Annotated[
        Literal["name", "risk"],
        Query(description="name: A to Z; risk: highest risk score first (IDN-11), then name"),
    ] = "name",
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> IdentityPage:
    stale_days: int = request.app.state.settings.stale_days
    now = datetime.now(UTC)
    filters: dict[str, Any] = {
        "identity_class": identity_class,
        "source": source,
        "enabled": enabled,
        "text": search,
        "stale": stale,
        "stale_before": None if stale is None else now - timedelta(days=stale_days),
    }
    repository = IdentityRepository(session)
    risk = RiskService(session, request.app.state.settings)
    if sort == "risk":
        # Order is by score, which needs the judgement itself: score every match and cut the page
        # afterwards.
        everything, total = repository.search(**filters, limit=None)
        scored = risk.assess(everything, now, bulk=True)
        ordered = sorted(
            everything, key=lambda i: (-scored[i.id].score.score, i.name.lower(), i.id)
        )
        start = (page - 1) * page_size
        shown = ordered[start : start + page_size]
        rows = [(i, evaluate(i, now, stale_days)) for i in shown]
        scores = {i.id: scored[i.id].score for i in shown}
    elif stale:
        # Order is by severity, which needs the judgement itself, so judge every flagged
        # account and cut the page afterwards.
        everything, total = repository.search(**filters, limit=None)
        judged = [(i, evaluate(i, now, stale_days)) for i in everything]
        judged.sort(
            key=lambda pair: (
                pair[1].severity != "high",
                -(pair[1].days_inactive or 0),
                pair[0].name.lower(),
                pair[0].id,
            )
        )
        start = (page - 1) * page_size
        rows = judged[start : start + page_size]
    else:
        found, total = repository.search(**filters, limit=page_size, offset=(page - 1) * page_size)
        rows = [(i, evaluate(i, now, stale_days)) for i in found]
    if sort != "risk":
        scores = {
            k: v.score for k, v in risk.assess([i for i, _h in rows], now, bulk=False).items()
        }
    return IdentityPage(
        items=[IdentityListItem.model_validate(_present(i, h, scores[i.id])) for i, h in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/permission-summary",
    summary="Excessive permissions across all identities",
    description=(
        "How many identities hold permissions, and what share has a finding: unused "
        "permissions, wildcards or everything-scoped grants. Declared before the "
        "{identity_id} routes."
    ),
    operation_id="permission_summary",
    response_model=PermissionSummaryResponse,
    responses=_AUTH_ERRORS,
)
def permission_summary(
    request: Request, _auth: Viewer, session: DbSession
) -> PermissionSummaryResponse:
    window: int = request.app.state.settings.unused_permission_days
    result = summarize(
        GrantRepository(session).all_with_class(),
        IdentityRepository(session).count(),
        datetime.now(UTC),
        window,
    )
    return PermissionSummaryResponse(
        window_days=window,
        identities=result.identities,
        with_grants=result.with_grants,
        usage_reported=result.usage_reported,
        excessive=result.excessive,
        percent_excessive=result.percent_excessive,
        by_severity=result.by_severity,
        by_class=result.by_class,
        grants=result.grants,
    )


_SEVERITY_ORDER = {"high": 0, "low": 1, "info": 2}


def _role_options(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    return {
        "timebound_max_days": settings.timebound_max_days,
        "admin_roles": frozenset(settings.admin_roles),
        "idle_days": settings.unused_permission_days,
    }


_CRED_SEVERITY = {"high": 0, "medium": 1, "low": 2}
_CRED_STATE_ORDER = {"overdue": 0, "unknown": 1, "ok": 2, "not_checked": 3, "inactive": 4}
_MFA_TIER = {
    "fido2": "phishing_resistant",
    "passkey": "phishing_resistant",
    "certificate": "phishing_resistant",
    "hardware_otp": "standard",
    "totp": "standard",
    "other": "standard",
}  # every other method is weak
MfaRule = Literal["mfa.none", "mfa.weak", "mfa.admin_not_phishing_resistant"]


@router.get(
    "/mfa-gaps",
    summary="Identities with missing, weak or not phishing-resistant MFA",
    description=(
        "Identities the source reports MFA for that have no MFA, only SMS, voice, email or push, "
        "or are privileged without a security key or passkey. Worst first, then by name. "
        "Identities with no MFA data are not listed: no data is not a gap. Machines and AI "
        "agents are left out. Declared before the {identity_id} routes."
    ),
    operation_id="list_mfa_gaps",
    response_model=MfaGapPage,
    responses=_AUTH_ERRORS,
)
def list_mfa_gaps(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    severity: Annotated[Literal["high", "medium", "low"] | None, Query()] = None,
    rule: Annotated[MfaRule | None, Query()] = None,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
    privileged: Annotated[bool | None, Query()] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> MfaGapPage:
    now = datetime.now(UTC)
    candidates = []  # identities that could have a finding, if privileged or not
    for _identity_id, group in groupby(
        MfaRepository(session).all_with_identity(), key=lambda row: row.identity_id
    ):
        rows = list(group)
        if rows[0].identity_class in MFA_EXEMPT_CLASSES or (source and rows[0].source != source):
            continue
        if analyze_mfa(rows, privileged_basis=None).state in ("none", "weak", "standard"):
            candidates.append(rows)

    found: list[tuple[Any, Any, str | None]] = []  # (identity row, finding, privilege evidence)
    if candidates:
        ids = {c[0].identity_id for c in candidates}
        attributes = IdentityRepository(session).attributes_for(ids)
        accounts = {
            c[0].identity_id: AccountView(
                c[0].source, c[0].external_id, c[0].name, attributes.get(c[0].identity_id, {})
            )
            for c in candidates
        }
        bases = privileged_bases(session, request.app.state.settings, accounts, now)
        for rows in candidates:
            basis = bases[rows[0].identity_id]
            finding = analyze_mfa(rows, privileged_basis=basis, enabled=rows[0].enabled).finding
            if finding is not None:
                found.append((rows[0], finding, basis))

    kept = [
        (row, finding, basis)
        for row, finding, basis in found
        if (not severity or finding.severity == severity)
        and (not rule or finding.rule == rule)
        and (privileged is None or (basis is not None) == privileged)
    ]
    kept.sort(key=lambda k: (_CRED_SEVERITY[k[1].severity], k[0].name.lower(), k[0].identity_id))
    start = (page - 1) * page_size
    return MfaGapPage(
        items=[
            MfaGapItem(
                identity_id=row.identity_id,
                name=row.name,
                external_id=row.external_id,
                source=row.source,
                enabled=row.enabled,
                privileged=basis is not None,
                rule=finding.rule,
                severity=finding.severity,
                best_method=finding.method,
                reason=finding.reason,
                recommendation=finding.recommendation,
            )
            for row, finding, basis in kept[start : start + page_size]
        ],
        total=len(kept),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/mfa-summary",
    summary="MFA coverage across identities",
    description=(
        "Of the identities MFA applies to (enabled, not a machine or AI agent), how many the "
        "source reports on, how many of those have MFA, and the split by strongest method and by "
        "strength. `coverage_percent` is of the identities with data; `reported_percent` says "
        "how much of the estate has data. Declared before the {identity_id} routes."
    ),
    operation_id="mfa_summary",
    response_model=MfaSummaryResponse,
    responses=_AUTH_ERRORS,
)
def mfa_summary(
    _auth: Viewer,
    session: DbSession,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
) -> MfaSummaryResponse:
    best: list[str] = []
    for _identity_id, group in groupby(
        MfaRepository(session).all_with_identity(), key=lambda row: row.identity_id
    ):
        rows = list(group)
        first = rows[0]
        if (
            not first.enabled
            or first.identity_class in MFA_EXEMPT_CLASSES
            or (source and first.source != source)
        ):
            continue
        best.append(analyze_mfa(rows, privileged_basis=None).best_method or "none")
    applicable = IdentityRepository(session).count_mfa_applicable(source)
    return MfaSummaryResponse(**asdict(summarize_coverage(best, max(applicable - len(best), 0))))


_CRED_OPTIONS_NOTE = (
    "The limits are TRUSTGRID_KEY_MAX_AGE_DAYS and TRUSTGRID_KEY_MAX_AGE_STANDARD_DAYS."
)


@router.get(
    "/overdue-credentials",
    summary="Credentials older than their rotation limit",
    description=(
        "Active keys, tokens and certificates older than 90 days for a privileged identity or "
        "180 days for any other, worst first (high, medium, low), then oldest. Passwords are not "
        "judged. " + _CRED_OPTIONS_NOTE + " Declared before the {identity_id} routes."
    ),
    operation_id="list_overdue_credentials",
    response_model=OverdueCredentialPage,
    responses=_AUTH_ERRORS,
)
def list_overdue_credentials(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    severity: Annotated[Literal["high", "medium", "low"] | None, Query()] = None,
    credential_type: Annotated[CredentialType | None, Query(alias="type")] = None,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
    privileged: Annotated[bool | None, Query()] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> OverdueCredentialPage:
    settings = request.app.state.settings
    now = datetime.now(UTC)
    shortest = timedelta(days=min(settings.key_max_age_days, settings.key_max_age_standard_days))
    candidates = []  # the credentials of each identity that has one past the shorter limit
    for _identity_id, group in groupby(
        CredentialRepository(session).all_with_identity(), key=lambda row: row.identity_id
    ):
        rows = list(group)
        if any(
            r.active and r.type != "password" and r.issued_at and now - r.issued_at > shortest
            for r in rows
        ):
            candidates.append(rows)

    found: list[tuple[CredentialFinding, Any, bool]] = []  # finding, identity row, privileged
    if candidates:
        attributes = IdentityRepository(session).attributes_for(
            {c[0].identity_id for c in candidates}
        )
        accounts = {
            c[0].identity_id: AccountView(
                c[0].source, c[0].external_id, c[0].name, attributes.get(c[0].identity_id, {})
            )
            for c in candidates
        }
        bases = privileged_bases(session, settings, accounts, now)
        for rows in candidates:
            basis = bases[rows[0].identity_id]
            analysis = analyze_credentials(
                rows,
                now,
                privileged_basis=basis,
                privileged_limit_days=settings.key_max_age_days,
                standard_limit_days=settings.key_max_age_standard_days,
                enabled=rows[0].enabled,
            )
            found.extend((f, rows[0], basis is not None) for f in analysis.findings)

    kept = [
        (f, row, is_privileged)
        for f, row, is_privileged in found
        if (not severity or f.severity == severity)
        and (not credential_type or f.type == credential_type)
        and (not source or row.source == source)
        and (privileged is None or is_privileged == privileged)
    ]
    kept.sort(
        key=lambda k: (
            _CRED_SEVERITY[k[0].severity],
            -k[0].age_days,
            k[1].name.lower(),
            k[0].credential_id,
        )
    )
    start = (page - 1) * page_size
    return OverdueCredentialPage(
        items=[
            OverdueCredentialItem(
                identity_id=row.identity_id,
                name=row.name,
                external_id=row.external_id,
                source=row.source,
                enabled=row.enabled,
                privileged=is_privileged,
                limit_days=settings.key_max_age_days
                if is_privileged
                else settings.key_max_age_standard_days,
                **asdict(f),
            )
            for f, row, is_privileged in kept[start : start + page_size]
        ],
        total=len(kept),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/standing-admins",
    summary="Identities that hold a standing administrator role",
    description=(
        "Identities with an administrator role that never expires (or expires further away "
        "than the time-bound limit), worst first: high, then low (disabled account), then info "
        "(allowlisted break-glass account). Roles come from `import_type=roles` files. "
        "Declared before the {identity_id} routes."
    ),
    operation_id="list_standing_admins",
    response_model=StandingAdminPage,
    responses=_AUTH_ERRORS,
)
def list_standing_admins(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    severity: Annotated[Literal["high", "low", "info"] | None, Query()] = None,
    identity_class: Annotated[
        Literal["human", "machine", "ai_agent", "shadow", "unclassified"] | None,
        Query(alias="class", description="Kind of identity"),
    ] = None,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> StandingAdminPage:
    settings = request.app.state.settings
    options = _role_options(request)
    now = datetime.now(UTC)
    found = []  # (first row of the identity, analysis)
    for _identity_id, group in groupby(
        RoleRepository(session).all_with_identity(), key=lambda row: row.identity_id
    ):
        rows = list(group)
        analysis = analyze_roles(rows, now, enabled=rows[0].enabled, break_glass=False, **options)
        if analysis.findings:
            found.append((rows[0], analysis))

    if settings.break_glass_accounts and found:
        # Only the few identities with a finding need their attributes (an email address may
        # be how a break-glass account is listed).
        listed = frozenset(settings.break_glass_accounts)
        attributes = IdentityRepository(session).attributes_for({r.identity_id for r, _ in found})
        roles = RoleRepository(session)
        for index, (row, _analysis) in enumerate(found):
            who = AccountView(
                row.source, row.external_id, row.name, attributes.get(row.identity_id, {})
            )
            if is_break_glass(who, listed):
                found[index] = (
                    row,
                    analyze_roles(
                        roles.for_identity(row.identity_id),
                        now,
                        enabled=row.enabled,
                        break_glass=True,
                        **options,
                    ),
                )

    kept = []  # (worst severity, row, analysis)
    for row, analysis in found:
        worst = min((f.severity for f in analysis.findings), key=_SEVERITY_ORDER.__getitem__)
        kind = row.identity_class or "unclassified"
        if (
            (severity and worst != severity)
            or (identity_class and kind != identity_class)
            or (source and row.source != source)
        ):
            continue
        kept.append((worst, row, analysis))
    kept.sort(key=lambda k: (_SEVERITY_ORDER[k[0]], k[1].name.lower(), k[1].identity_id))
    start = (page - 1) * page_size
    return StandingAdminPage(
        items=[
            StandingAdminItem(
                identity_id=row.identity_id,
                name=row.name,
                external_id=row.external_id,
                source=row.source,
                identity_class=row.identity_class,
                enabled=row.enabled,
                break_glass=analysis.break_glass,
                severity=worst,
                findings=[RoleFindingItem(**asdict(f)) for f in analysis.findings],
            )
            for worst, row, analysis in kept[start : start + page_size]
        ],
        total=len(kept),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{identity_id}",
    summary="Identity detail",
    operation_id="get_identity",
    response_model=IdentityDetail,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such identity"}},
)
def get_identity(
    identity_id: str, request: Request, _auth: Viewer, session: DbSession
) -> IdentityDetail:
    identity = IdentityRepository(session).get(identity_id)
    if identity is None:
        raise NotFoundError("Identity not found")
    now = datetime.now(UTC)
    settings = request.app.state.settings
    risk = RiskService(session, settings).assess([identity], now, bulk=False)[identity.id].score
    return IdentityDetail.model_validate(
        _present(identity, evaluate(identity, now, settings.stale_days), risk)
    )


_STATE_ORDER = {"unused": 0, "unknown": 1, "new": 2, "used": 3}


@router.get(
    "/{identity_id}/permissions",
    summary="Granted against used permissions of one identity",
    description=(
        "Counts, findings and one page of the grants, unused first. The counts and findings "
        "cover every grant; `status` filters only the list."
    ),
    operation_id="get_identity_permissions",
    response_model=PermissionReport,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such identity"}},
)
def get_identity_permissions(
    identity_id: str,
    request: Request,
    _auth: Viewer,
    session: DbSession,
    status: Annotated[
        Literal["used", "unused", "new", "unknown"] | None,
        Query(description="Only grants in this state"),
    ] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 100,
) -> PermissionReport:
    if IdentityRepository(session).get(identity_id) is None:
        raise NotFoundError("Identity not found")
    window: int = request.app.state.settings.unused_permission_days
    analysis = analyze(
        GrantRepository(session).for_identity(identity_id), datetime.now(UTC), window
    )
    shown = [s for s in analysis.statuses if status is None or s.status == status]
    shown.sort(key=lambda s: _STATE_ORDER[s.status])  # stable: permission order within a state
    start = (page - 1) * page_size
    return PermissionReport(
        identity_id=identity_id,
        window_days=window,
        granted=analysis.granted,
        used=analysis.used,
        unused=analysis.unused,
        new=analysis.new,
        unknown=analysis.unknown,
        usage_reported=analysis.usage_assessed,
        excessive=analysis.excessive,
        severity=analysis.severity,
        findings=[FindingItem(**asdict(f)) for f in analysis.findings],
        grants=[
            GrantItem(
                permission=s.grant.permission,
                scope=s.grant.scope,
                granted_at=s.grant.granted_at,
                last_used=s.grant.last_used,
                usage_known=s.grant.usage_known,
                status=s.status,
            )
            for s in shown[start : start + page_size]
        ],
        grants_total=len(shown),
        page=page,
        page_size=page_size,
    )


_ROLE_STATE_ORDER = {"standing": 0, "time_bound": 1, "expired": 2, "not_admin": 3}


@router.get(
    "/{identity_id}/roles",
    summary="Roles of one identity and which administrator roles are standing",
    description=(
        "Counts, findings (with a just-in-time recommendation) and one page of the roles, "
        "standing first. The counts and findings cover every role; `state` filters only the list."
    ),
    operation_id="get_identity_roles",
    response_model=RoleReport,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such identity"}},
)
def get_identity_roles(
    identity_id: str,
    request: Request,
    _auth: Viewer,
    session: DbSession,
    state: Annotated[
        Literal["standing", "time_bound", "expired", "not_admin"] | None,
        Query(description="Only roles in this state"),
    ] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 100,
) -> RoleReport:
    identity = IdentityRepository(session).get(identity_id)
    if identity is None:
        raise NotFoundError("Identity not found")
    settings = request.app.state.settings
    options = _role_options(request)
    glass = is_break_glass(identity, frozenset(settings.break_glass_accounts))
    analysis = analyze_roles(
        RoleRepository(session).for_identity(identity_id),
        datetime.now(UTC),
        enabled=identity.enabled,
        break_glass=glass,
        **options,
    )
    shown = [s for s in analysis.roles if state is None or s.state == state]
    shown.sort(key=lambda s: _ROLE_STATE_ORDER[s.state])
    start = (page - 1) * page_size
    worst = min(
        (f.severity for f in analysis.findings), key=_SEVERITY_ORDER.__getitem__, default=None
    )
    return RoleReport(
        identity_id=identity_id,
        timebound_max_days=settings.timebound_max_days,
        admin_roles=analysis.admin_roles,
        standing=analysis.standing,
        time_bound=analysis.time_bound,
        expired=analysis.expired,
        break_glass=analysis.break_glass,
        severity=worst,
        findings=[RoleFindingItem(**asdict(f)) for f in analysis.findings],
        roles=[
            RoleItem(
                role=s.grant.role,
                scope=s.grant.scope,
                granted_at=s.grant.granted_at,
                expires_at=s.grant.expires_at,
                last_used=s.grant.last_used,
                usage_known=s.grant.usage_known,
                state=s.state,
            )
            for s in shown[start : start + page_size]
        ],
        roles_total=len(shown),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{identity_id}/credentials",
    summary="Credentials of one identity and which are past their rotation limit",
    description=(
        "Findings (with a rotate-or-delete recommendation) and one page of the credentials, "
        "overdue first. `state` filters only the list. The limit is the privileged one when the "
        "identity is privileged (the evidence is named, never a name). " + _CRED_OPTIONS_NOTE
    ),
    operation_id="get_identity_credentials",
    response_model=CredentialReport,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such identity"}},
)
def get_identity_credentials(
    identity_id: str,
    request: Request,
    _auth: Viewer,
    session: DbSession,
    state: Annotated[
        Literal["ok", "overdue", "inactive", "unknown", "not_checked"] | None,
        Query(description="Only credentials in this state"),
    ] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=500)] = 100,
) -> CredentialReport:
    identity = IdentityRepository(session).get(identity_id)
    if identity is None:
        raise NotFoundError("Identity not found")
    settings = request.app.state.settings
    now = datetime.now(UTC)
    basis = privileged_bases(session, settings, {identity_id: identity}, now)[identity_id]
    analysis = analyze_credentials(
        CredentialRepository(session).for_identity(identity_id),
        now,
        privileged_basis=basis,
        privileged_limit_days=settings.key_max_age_days,
        standard_limit_days=settings.key_max_age_standard_days,
        enabled=identity.enabled,
    )
    shown = [s for s in analysis.statuses if state is None or s.state == state]
    shown.sort(
        key=lambda s: (_CRED_STATE_ORDER[s.state], -(s.age_days or 0), s.credential.credential_id)
    )
    start = (page - 1) * page_size
    worst = min(
        (f.severity for f in analysis.findings), key=_CRED_SEVERITY.__getitem__, default=None
    )
    return CredentialReport(
        identity_id=identity_id,
        privileged=basis is not None,
        privileged_basis=basis,
        limit_days=analysis.limit_days,
        overdue=len(analysis.findings),
        severity=worst,
        findings=[CredentialFindingItem(**asdict(f)) for f in analysis.findings],
        credentials=[
            CredentialItem(
                credential_id=s.credential.credential_id,
                type=s.credential.type,
                issued_at=s.credential.issued_at,
                last_used=s.credential.last_used,
                usage_known=s.credential.usage_known,
                active=s.credential.active,
                state=s.state,
                age_days=s.age_days,
                limit_days=s.limit_days,
            )
            for s in shown[start : start + page_size]
        ],
        credentials_total=len(shown),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{identity_id}/mfa",
    summary="Multi-factor methods of one identity and what is wrong with them",
    description=(
        "The state of the strongest active method, the methods (strongest first) and the finding "
        "if there is one. An identity with no MFA data is `unknown`, never a finding. Machines "
        "and AI agents are `not_applicable`."
    ),
    operation_id="get_identity_mfa",
    response_model=MfaReport,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such identity"}},
)
def get_identity_mfa(
    identity_id: str, request: Request, _auth: Viewer, session: DbSession
) -> MfaReport:
    identity = IdentityRepository(session).get(identity_id)
    if identity is None:
        raise NotFoundError("Identity not found")
    cls = identity.identity_class.value if identity.identity_class else None
    if cls in MFA_EXEMPT_CLASSES:
        return MfaReport(
            identity_id=identity_id,
            applicable=False,
            state="not_applicable",
            best_method=None,
            privileged=False,
            privileged_basis=None,
            findings=[],
            methods=[],
        )
    basis = privileged_bases(
        session, request.app.state.settings, {identity_id: identity}, datetime.now(UTC)
    )[identity_id]
    stored = MfaRepository(session).for_identity(identity_id)
    analysis = analyze_mfa(stored, privileged_basis=basis, enabled=identity.enabled)
    order = {m: i for i, m in enumerate(METHOD_ORDER)}
    shown = sorted((x for x in stored if x.method != "none"), key=lambda x: order[x.method])
    return MfaReport(
        identity_id=identity_id,
        applicable=True,
        state=analysis.state,
        best_method=analysis.best_method,
        privileged=basis is not None,
        privileged_basis=basis,
        findings=[MfaFindingItem(**asdict(analysis.finding))] if analysis.finding else [],
        methods=[
            MfaMethodItem(
                method=x.method,
                active=x.active,
                strength=_MFA_TIER.get(x.method, "weak"),
            )
            for x in shown
        ],
    )


@router.post(
    "/classify",
    summary="Classify identities again",
    description=(
        "Applies the classification rules to every identity whose class the source system did "
        "not state. Imports do this automatically; use this after changing the sanctioned "
        "sources setting. Safe to repeat: a second run changes nothing."
    ),
    operation_id="classify_identities",
    response_model=ClassifyResponse,
    responses={
        **_AUTH_ERRORS,
        403: {"model": ErrorResponse, "description": "Analyst role required"},
    },
)
async def classify_identities(
    request: Request, _auth: Analyst, session: DbSession
) -> ClassifyResponse:
    settings = request.app.state.settings

    def work() -> ClassifyResponse:
        with bulk_write_lock:
            result = ClassificationService(session, settings).run()
            record(  # also when nothing changed: a bulk reclassification was asked for
                session,
                "identities.classified",
                target_type="identities",
                after={
                    "examined": result.examined,
                    "changed": result.changed,
                    "by_class": result.by_class,
                },
            )
            session.commit()
            return ClassifyResponse(
                examined=result.examined, changed=result.changed, by_class=result.by_class
            )

    try:
        return await run_in_threadpool(work)
    except BaseException:
        session.rollback()
        raise
