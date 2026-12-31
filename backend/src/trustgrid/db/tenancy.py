"""Keep each organization's data apart (FND-15).

Every row that belongs to an organization carries its id (identities, imports, events and purge
records directly; permissions, roles, credentials and MFA methods through their identity). A
request sets the organization its session works for, and from then on every query that reads or
changes those tables gets the organization filter added here, in one place, instead of each query
having to remember it. A customer user is always scoped to their own organization; platform staff
are unscoped (all organizations) unless they name one. tests/integration/test_fnd_15_sql_guard.py
checks the SQL of every read route for the filter.

Inserts are not filtered: the repositories set the organization on the rows they create, from the
session's scope or the default organization.
"""

from functools import lru_cache
from typing import Any

from sqlalchemy import event, select, text
from sqlalchemy.engine import Connection
from sqlalchemy.orm import (
    ORMExecuteState,
    Session,
    SessionTransaction,
    sessionmaker,
    with_loader_criteria,
)

from trustgrid.db.models import (
    AccessLinkRecord,
    AlertRecord,
    ApiKeyRecord,
    AuditExportTargetRecord,
    BackgroundJobRecord,
    CollectorRecord,
    CollectorRunRecord,
    CorrelationDecisionRecord,
    CredentialRecord,
    DatasetPurgeRecord,
    ElevationRecord,
    EventRecord,
    HrRecord,
    IdentityRecord,
    IdentityRiskSnapshotRecord,
    ImportRecord,
    IncidentActivityRecord,
    IncidentEvidenceRecord,
    IncidentRecord,
    InfraAssetRecord,
    IntegrationRecord,
    LiveConnectionRecord,
    MfaRecord,
    OrganizationPolicyRecord,
    OrganizationRiskSnapshotRecord,
    PermissionGrantRecord,
    PersonRecord,
    PlaybookRunRecord,
    QuarantineRecord,
    RawLogObjectRecord,
    ReferenceEntryRecord,
    RetentionPolicyRecord,
    RoleGrantRecord,
    RunActionRecord,
    SamlAssertionUsedRecord,
    SamlProviderRecord,
    ScimTokenRecord,
    SimulatedTargetRecord,
    SupplyChangeRecord,
    SupplyPackageRecord,
    SupplyProjectRecord,
    VerificationRecord,
)
from trustgrid.db.rls import ALL_ORGANIZATIONS, RLS_SETTING
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID

_KEY = "organization_id"
_DIRECT = (
    IdentityRecord,
    ImportRecord,
    EventRecord,
    DatasetPurgeRecord,
    HrRecord,
    AccessLinkRecord,
    IntegrationRecord,
    CorrelationDecisionRecord,
    QuarantineRecord,
    CollectorRecord,
    CollectorRunRecord,
    AlertRecord,
    IncidentActivityRecord,
    IncidentEvidenceRecord,
    IncidentRecord,
    SupplyPackageRecord,
    SupplyProjectRecord,
    InfraAssetRecord,
    PersonRecord,
    ReferenceEntryRecord,
    SupplyChangeRecord,
    SimulatedTargetRecord,
    PlaybookRunRecord,
    RunActionRecord,
    ElevationRecord,
    VerificationRecord,
    LiveConnectionRecord,
    BackgroundJobRecord,
    IdentityRiskSnapshotRecord,
    OrganizationRiskSnapshotRecord,
    OrganizationPolicyRecord,
    AuditExportTargetRecord,
    RetentionPolicyRecord,
    SamlAssertionUsedRecord,
    SamlProviderRecord,
    ScimTokenRecord,
    ApiKeyRecord,
    RawLogObjectRecord,
)
_THROUGH_IDENTITY = (PermissionGrantRecord, RoleGrantRecord, CredentialRecord, MfaRecord)


def direct_tenant_table_names() -> tuple[str, ...]:
    return tuple(model.__tablename__ for model in _DIRECT)


def identity_tenant_table_names() -> tuple[str, ...]:
    return tuple(model.__tablename__ for model in _THROUGH_IDENTITY)


def _apply_pg_rls_scope(connection: Connection, organization_id: str | None) -> None:
    """Bind the transaction-local PostgreSQL RLS setting (FND-20). No-op on SQLite."""
    if connection.dialect.name != "postgresql":
        return
    value = organization_id if organization_id is not None else ALL_ORGANIZATIONS
    connection.execute(
        text(f"SELECT set_config('{RLS_SETTING}', :org, true)"),
        {"org": value},
    )


def scope_session(session: Session, organization_id: str | None) -> None:
    """Make the session see only this organization (None: all of them)."""
    session.info[_KEY] = organization_id
    if session.in_transaction():
        _apply_pg_rls_scope(session.connection(), organization_id)


def _on_after_begin(
    session: Session, _transaction: SessionTransaction, connection: Connection
) -> None:
    _apply_pg_rls_scope(connection, current_organization(session))


def current_organization(session: Session) -> str | None:
    value = session.info.get(_KEY)
    return value if isinstance(value, str) else None


def organization_for_insert(session: Session) -> str:
    """The organization new rows belong to: the session's, or the default."""
    return current_organization(session) or DEFAULT_ORGANIZATION_ID


@lru_cache(maxsize=256)
def _criteria_for(organization_id: str) -> tuple[Any, ...]:
    mine = select(IdentityRecord.id).where(IdentityRecord.organization_id == organization_id)
    return tuple(
        [
            with_loader_criteria(
                model, model.organization_id == organization_id, include_aliases=True
            )
            for model in _DIRECT
        ]
        + [
            with_loader_criteria(model, model.identity_id.in_(mine), include_aliases=True)
            for model in _THROUGH_IDENTITY
        ]
    )


def _filter(state: ORMExecuteState) -> None:
    organization_id = current_organization(state.session)
    if organization_id is None or state.is_insert:
        return
    if (state.is_update or state.is_delete) and isinstance(state.parameters, list | tuple):
        return  # a bulk update by primary key: its rows were found by a filtered query
    state.statement = state.statement.options(*_criteria_for(organization_id))


def install_tenancy(factory: sessionmaker[Session]) -> None:
    event.listen(factory, "do_orm_execute", _filter)
    event.listen(factory, "after_begin", _on_after_begin)
