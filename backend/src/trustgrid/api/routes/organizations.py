"""Organizations: who owns which data (FND-15). Staff can list them; only an admin can create or
change one. A customer cannot see this list at all."""

import secrets
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.routes.users import user_detail
from trustgrid.api.schemas import (
    ErrorResponse,
    OrganizationCreate,
    OrganizationOnboard,
    OrganizationOnboarded,
    OrganizationOverviewRow,
    OrganizationPage,
    OrganizationPolicyResponse,
    OrganizationPolicyUpdate,
    OrganizationResponse,
    OrganizationUpdate,
    PlatformOverview,
    RetentionPolicyResponse,
    RetentionPolicyUpdate,
    RetentionRunResponse,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.policy import OrgAccessPolicy, PolicyRepository
from trustgrid.auth.service import AuthContext
from trustgrid.auth.users import create_user
from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.retention import RetentionPolicy, RetentionRepository, enforce_retention
from trustgrid.db.scrub import scrub_again
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import Organization
from trustgrid.schemas.user import Role

router = APIRouter(prefix="/organizations", tags=["organizations"])
log = get_logger("trustgrid.organizations")
Reader = Annotated[AuthContext, Depends(require_permission(Permission.ORGANIZATIONS_READ))]
Manager = Annotated[AuthContext, Depends(require_permission(Permission.ORGANIZATIONS_MANAGE))]

_ERRORS = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
}


def _response(organization: Organization, identities: int) -> OrganizationResponse:
    return OrganizationResponse(
        id=organization.id,
        name=organization.name,
        active=organization.active,
        identities=identities,
        created_at=organization.created_at,
    )


def _create(session: Session, name: str) -> Organization:
    created = OrganizationRepository(session).add(Organization(name=name))
    record(
        session,
        "organization.created",
        target_type="organization",
        target_id=created.id,
        after={"name": created.name, "active": created.active},
        organization_id=created.id,
    )
    return created


@router.get(
    "",
    summary="List organizations",
    operation_id="list_organizations",
    response_model=OrganizationPage,
    responses=_ERRORS,  # type: ignore[arg-type]
)
def list_organizations(_auth: Reader, session: DbSession) -> OrganizationPage:
    items = [_response(o, n) for o, n in OrganizationRepository(session).list_with_counts()]
    return OrganizationPage(items=items, total=len(items))


@router.post(
    "",
    summary="Create an organization",
    operation_id="create_organization",
    status_code=201,
    response_model=OrganizationResponse,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        409: {"model": ErrorResponse, "description": "The name is taken"},
    },
)
def create_organization(
    body: OrganizationCreate, auth: Manager, session: DbSession
) -> OrganizationResponse:
    created = _create(session, body.name)
    session.commit()
    log.info("organization_created", organization_id=created.id, by=auth.user.id)
    return _response(created, 0)


@router.get(
    "/overview",
    summary="Every organization at a glance",
    description="For the platform console: users, identities and events of each organization.",
    operation_id="platform_overview",
    response_model=PlatformOverview,
    responses=_ERRORS,  # type: ignore[arg-type]
)
def platform_overview(_auth: Manager, session: DbSession) -> PlatformOverview:
    repository = OrganizationRepository(session)
    return PlatformOverview(
        items=[
            OrganizationOverviewRow(
                **_response(use.organization, use.identities).model_dump(),
                enterprise_users=use.enterprise_users,
                customer_users=use.customer_users,
                events=use.events,
                last_event_at=use.last_event_at,
                collectors=use.collectors,
                collectors_failing=use.collectors_failing,
            )
            for use in repository.overview()
        ],
        staff_users=repository.staff_count(),
    )


@router.post(
    "/onboard",
    summary="Create an organization with its first enterprise administrator",
    description=(
        "Both are created or neither is. The temporary password is shown once, in this answer; "
        "the administrator chooses their own at the first sign-in."
    ),
    operation_id="onboard_organization",
    status_code=201,
    response_model=OrganizationOnboarded,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        409: {"model": ErrorResponse, "description": "The name or the email is taken"},
    },
)
def onboard_organization(
    body: OrganizationOnboard, response: Response, auth: Manager, session: DbSession
) -> OrganizationOnboarded:
    created = _create(session, body.name)
    temporary = secrets.token_urlsafe(16)
    try:
        user = create_user(
            session,
            body.admin_email,
            temporary,
            Role.ENTERPRISE,
            created.id,
            must_change_password=True,
        )
    except ValueError as error:  # not an email address
        session.rollback()
        raise InvalidRequestError(str(error)) from None
    session.commit()
    log.info(
        "organization_onboarded", organization_id=created.id, admin_id=user.id, by=auth.user.id
    )
    response.headers["Cache-Control"] = "no-store"
    return OrganizationOnboarded(
        organization=_response(created, 0), admin=user_detail(user), temporary_password=temporary
    )


@router.patch(
    "/{organization_id}",
    summary="Rename or deactivate an organization",
    description="An inactive organization's customers are refused until it is made active again.",
    operation_id="update_organization",
    response_model=OrganizationResponse,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        404: {"model": ErrorResponse, "description": "No such organization"},
        409: {"model": ErrorResponse, "description": "The name is taken"},
    },
)
def update_organization(
    organization_id: str, body: OrganizationUpdate, auth: Manager, session: DbSession
) -> OrganizationResponse:
    repository = OrganizationRepository(session)
    previous = repository.get(organization_id)
    updated = repository.update(organization_id, name=body.name, active=body.active)
    if updated is None or previous is None:
        raise NotFoundError("Organization not found")
    changes = {
        name: (old, new)
        for name, old, new in (
            ("name", previous.name, updated.name),
            ("active", previous.active, updated.active),
        )
        if old != new
    }
    if changes:
        record(
            session,
            "organization.updated",
            target_type="organization",
            target_id=organization_id,
            before={name: old for name, (old, _new) in changes.items()},
            after={name: new for name, (_old, new) in changes.items()},
            organization_id=organization_id,
        )
    session.commit()
    log.info("organization_updated", organization_id=organization_id, by=auth.user.id)
    return _response(updated, repository.identity_count(organization_id))


def _policy_response(policy: OrgAccessPolicy) -> OrganizationPolicyResponse:
    return OrganizationPolicyResponse(
        organization_id=policy.organization_id,
        ip_allowlist=list(policy.ip_allowlist),
        session_max_hours=policy.session_max_hours,
        access_token_minutes=policy.access_token_minutes,
        require_mfa=policy.require_mfa,
        updated_by=policy.updated_by,
        updated_at=policy.updated_at,
    )


@router.get(
    "/{organization_id}/policy",
    summary="Read an organization's access policy",
    operation_id="get_organization_policy",
    response_model=OrganizationPolicyResponse,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        404: {"model": ErrorResponse, "description": "No such organization"},
    },
)
def get_organization_policy(
    organization_id: str, _auth: Reader, session: DbSession
) -> OrganizationPolicyResponse:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    scope_session(session, organization_id)
    return _policy_response(PolicyRepository(session).get(organization_id))


@router.put(
    "/{organization_id}/policy",
    summary="Set an organization's IP allowlist, session cap, and MFA requirement",
    operation_id="update_organization_policy",
    response_model=OrganizationPolicyResponse,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        404: {"model": ErrorResponse, "description": "No such organization"},
    },
)
def update_organization_policy(
    organization_id: str,
    body: OrganizationPolicyUpdate,
    auth: Manager,
    session: DbSession,
) -> OrganizationPolicyResponse:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    scope_session(session, organization_id)
    before, after = PolicyRepository(session).upsert(
        organization_id,
        ip_allowlist=body.ip_allowlist,
        session_max_hours=body.session_max_hours,
        access_token_minutes=body.access_token_minutes,
        require_mfa=body.require_mfa,
        updated_by=auth.user.email,
    )
    record(
        session,
        "organization.policy_updated",
        target_type="organization_policy",
        target_id=organization_id,
        before=before.as_audit_dict(),
        after=after.as_audit_dict(),
        organization_id=organization_id,
    )
    session.commit()
    log.info("organization_policy_updated", organization_id=organization_id, by=auth.user.id)
    return _policy_response(after)


def _retention_response(policy: RetentionPolicy) -> RetentionPolicyResponse:
    return RetentionPolicyResponse(
        organization_id=policy.organization_id,
        events_days=policy.events_days,
        alerts_days=policy.alerts_days,
        incidents_days=policy.incidents_days,
        quarantine_days=policy.quarantine_days,
        jobs_days=policy.jobs_days,
        enabled=policy.enabled,
        last_run_at=policy.last_run_at,
        last_deleted=policy.last_deleted,
        updated_by=policy.updated_by,
        updated_at=policy.updated_at,
    )


@router.get(
    "/{organization_id}/retention",
    summary="Read an organization's data retention policy",
    operation_id="get_organization_retention",
    response_model=RetentionPolicyResponse,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        404: {"model": ErrorResponse, "description": "No such organization"},
    },
)
def get_organization_retention(
    organization_id: str, _auth: Reader, session: DbSession
) -> RetentionPolicyResponse:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    scope_session(session, organization_id)
    return _retention_response(RetentionRepository(session).get(organization_id))


@router.put(
    "/{organization_id}/retention",
    summary="Configure per-organization data retention windows",
    operation_id="update_organization_retention",
    response_model=RetentionPolicyResponse,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        404: {"model": ErrorResponse, "description": "No such organization"},
    },
)
def update_organization_retention(
    organization_id: str,
    body: RetentionPolicyUpdate,
    auth: Manager,
    session: DbSession,
) -> RetentionPolicyResponse:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    scope_session(session, organization_id)
    before, after = RetentionRepository(session).upsert(
        organization_id,
        events_days=body.events_days,
        alerts_days=body.alerts_days,
        incidents_days=body.incidents_days,
        quarantine_days=body.quarantine_days,
        jobs_days=body.jobs_days,
        enabled=body.enabled,
        updated_by=auth.user.email,
    )
    record(
        session,
        "retention.updated",
        target_type="retention_policy",
        target_id=organization_id,
        before=before.as_audit_dict(),
        after=after.as_audit_dict(),
        organization_id=organization_id,
    )
    session.commit()
    return _retention_response(after)


@router.post(
    "/{organization_id}/retention/run",
    summary="Enforce an organization's data retention policy now",
    operation_id="run_organization_retention",
    response_model=RetentionRunResponse,
    responses={
        **_ERRORS,  # type: ignore[dict-item]
        404: {"model": ErrorResponse, "description": "No such organization"},
    },
)
def run_organization_retention(
    organization_id: str,
    request: Request,
    _auth: Manager,
    session: DbSession,
) -> RetentionRunResponse:
    if OrganizationRepository(session).get(organization_id) is None:
        raise NotFoundError("Organization not found")
    summary = enforce_retention(
        session,
        organization_id,
        force=True,
        raw_log_store=getattr(request.app.state, "raw_log_store", None),
        clickhouse_store=getattr(request.app.state, "clickhouse_store", None),
    )
    record(
        session,
        "retention.purged",
        target_type="retention_policy",
        target_id=organization_id,
        after={"total_deleted": summary.total_deleted, **summary.counts_dict()},
        organization_id=organization_id,
    )
    session.commit()
    scrub_again(request.app.state.engine)
    return RetentionRunResponse(
        organization_id=summary.organization_id,
        events_deleted=summary.events_deleted,
        alerts_deleted=summary.alerts_deleted,
        incidents_deleted=summary.incidents_deleted,
        quarantine_deleted=summary.quarantine_deleted,
        jobs_deleted=summary.jobs_deleted,
        raw_logs_deleted=summary.raw_logs_deleted,
        total_deleted=summary.total_deleted,
        ran_at=summary.ran_at,
    )
