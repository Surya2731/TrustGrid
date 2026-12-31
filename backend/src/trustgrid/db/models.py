"""Database tables. Keep in sync with db/migrations/versions (a test checks this)."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    DDL,
    JSON,
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    event,
    insert,
)
from sqlalchemy import text as sql_text
from sqlalchemy.orm import Mapped, mapped_column

from trustgrid.db.base import Base
from trustgrid.db.dialect import PG_APPEND_ONLY_STATEMENTS, PG_EVENTS_SEQ_STATEMENTS
from trustgrid.db.types import UTCDateTime
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID, DEFAULT_ORGANIZATION_NAME


class OrganizationRecord(Base):
    """The owner of a set of identities and their data (FND-15)."""

    __tablename__ = "organizations"
    __table_args__ = (UniqueConstraint("name", name="uq_organizations_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    active: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


@event.listens_for(OrganizationRecord.__table__, "after_create")
def _create_default_organization(target: Any, connection: Any, **_kw: Any) -> None:
    """A schema made from the models (tests, a fresh database) gets the default organization the
    migration creates for a migrated one."""
    now = datetime.now(UTC)
    connection.execute(
        insert(target).values(
            id=DEFAULT_ORGANIZATION_ID,
            name=DEFAULT_ORGANIZATION_NAME,
            active=True,
            created_at=now,
            updated_at=now,
        )
    )


def _organization() -> Mapped[str]:
    return mapped_column(ForeignKey("organizations.id"), index=True)


class IdentityRecord(Base):
    __tablename__ = "identities"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "source", "external_id", name="uq_identities_org_source_external_id"
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    source: Mapped[str] = mapped_column(String(64))
    external_id: Mapped[str] = mapped_column(String(255))
    name: Mapped[str] = mapped_column(String(255))
    identity_class: Mapped[str | None] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean)
    last_login: Mapped[datetime | None] = mapped_column(UTCDateTime)
    account_created: Mapped[datetime | None] = mapped_column(UTCDateTime)
    owner: Mapped[str | None] = mapped_column(String(255))
    class_source: Mapped[str | None] = mapped_column(String(8))
    class_rule: Mapped[str | None] = mapped_column(String(48))
    class_reason: Mapped[str | None] = mapped_column(String(255))
    raw_attributes: Mapped[dict[str, Any]] = mapped_column(JSON)
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class PermissionGrantRecord(Base):
    """One permission held by an identity. Deleted with the identity (IDN-04)."""

    __tablename__ = "permission_grants"
    __table_args__ = (
        UniqueConstraint(
            "identity_id",
            "permission",
            "scope",
            name="uq_permission_grants_identity_permission_scope",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("identities.id", ondelete="CASCADE"))
    permission: Mapped[str] = mapped_column(String(255))
    scope: Mapped[str] = mapped_column(String(255))
    granted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_used: Mapped[datetime | None] = mapped_column(UTCDateTime)
    usage_known: Mapped[bool] = mapped_column(Boolean)
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class RoleGrantRecord(Base):
    """One role held by an identity, with an optional expiry. Deleted with the identity (IDN-05)."""

    __tablename__ = "role_grants"
    __table_args__ = (
        UniqueConstraint("identity_id", "role", "scope", name="uq_role_grants_identity_role_scope"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("identities.id", ondelete="CASCADE"))
    role: Mapped[str] = mapped_column(String(255))
    scope: Mapped[str] = mapped_column(String(255))
    granted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_used: Mapped[datetime | None] = mapped_column(UTCDateTime)
    usage_known: Mapped[bool] = mapped_column(Boolean)
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class CredentialRecord(Base):
    """A credential of an identity (facts only, never the secret); deleted with it (IDN-06)."""

    __tablename__ = "credentials"
    __table_args__ = (
        UniqueConstraint("identity_id", "credential_id", name="uq_credentials_identity_credential"),
        Index("ix_credentials_fingerprint", "fingerprint"),  # reuse look-ups (IDN-15)
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("identities.id", ondelete="CASCADE"))
    credential_id: Mapped[str] = mapped_column(String(128))
    type: Mapped[str] = mapped_column(String(16))
    issued_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_used: Mapped[datetime | None] = mapped_column(UTCDateTime)
    usage_known: Mapped[bool] = mapped_column(Boolean)
    active: Mapped[bool] = mapped_column(Boolean)
    fingerprint: Mapped[str | None] = mapped_column(String(128))  # a hash, never a secret
    environment: Mapped[str | None] = mapped_column(String(32))
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class MfaRecord(Base):
    """A multi-factor method an identity has enrolled (kind only); deleted with it (IDN-07)."""

    __tablename__ = "mfa_methods"
    __table_args__ = (
        UniqueConstraint("identity_id", "method", name="uq_mfa_methods_identity_method"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("identities.id", ondelete="CASCADE"))
    method: Mapped[str] = mapped_column(String(16))
    active: Mapped[bool] = mapped_column(Boolean)
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class EventRecord(Base):
    __tablename__ = "events"
    __table_args__ = (
        # Sign-ins from many devices (IDN-08), and which surfaces send logs (TEL-12): both look at a
        # whole period, and with these they need not read the events themselves.
        Index(
            "ix_events_org_ts_device",
            "organization_id",
            "ts",
            "actor_id",
            "device_id",
            sqlite_where=sql_text("device_id IS NOT NULL"),
            postgresql_where=sql_text("device_id IS NOT NULL"),
        ),
        # The timeline of one login (TEL-03), written in any case.
        Index(
            "ix_events_org_actor_lower",
            "organization_id",
            sql_text("lower(actor_id)"),
            "ts",
        ),
        Index(
            "ix_events_org_name_lower",
            "organization_id",
            sql_text("lower(actor_name)"),
            "ts",
        ),
        Index(  # and of one address
            "ix_events_org_ip",
            "organization_id",
            "src_ip",
            "ts",
            sqlite_where=sql_text("src_ip IS NOT NULL"),
            postgresql_where=sql_text("src_ip IS NOT NULL"),
        ),
        Index(
            "ix_events_org_surface",
            "organization_id",
            "surface",
            "source_type",
            "source_id",
            "ts",
        ),
        Index("ix_events_org_seq", "organization_id", "seq"),
        Index("ix_events_ts", "ts"),
        Index("ix_events_actor_id_ts", "actor_id", "ts"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    # Monotonic arrival order on PostgreSQL (FND-28); SQLite uses its built-in rowid.
    seq: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    organization_id: Mapped[str] = _organization()
    ts: Mapped[datetime] = mapped_column(UTCDateTime)
    source_type: Mapped[str] = mapped_column(String(32))
    source_id: Mapped[str] = mapped_column(String(128))
    surface: Mapped[str] = mapped_column(String(32))
    actor_id: Mapped[str] = mapped_column(String(255))
    actor_type: Mapped[str] = mapped_column(String(16))
    actor_name: Mapped[str] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str | None] = mapped_column(String(64))
    target_id: Mapped[str | None] = mapped_column(String(255))
    outcome: Mapped[str] = mapped_column(String(16))
    src_ip: Mapped[str | None] = mapped_column(String(45))
    device_id: Mapped[str | None] = mapped_column(String(255))
    session_id: Mapped[str | None] = mapped_column(String(255))
    geo: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON)
    raw: Mapped[str | dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    synthetic: Mapped[bool] = mapped_column(Boolean)


class RuleSettingRecord(Base):
    """What an admin changed about a detection rule: on or off, tuned numbers (TEL-05). One row
    per rule, for the whole installation: detections are the product's, not one organization's."""

    __tablename__ = "rule_settings"

    rule_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    enabled: Mapped[bool | None] = mapped_column(Boolean)  # None: as the rule file says
    params: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    updated_by: Mapped[str | None] = mapped_column(String(36))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class QuarantineRecord(Base):
    """A log record that was not turned into an event, and why (TEL-02). `record` holds the
    original when there is one (a line that would not parse has none: only its position)."""

    __tablename__ = "quarantined_events"
    __table_args__ = (
        Index("ix_quarantined_events_source_id", "source_id"),
        Index("ix_quarantined_events_quarantined_at", "quarantined_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    quarantined_at: Mapped[datetime] = mapped_column(UTCDateTime)
    parser: Mapped[str] = mapped_column(String(32))
    source_id: Mapped[str] = mapped_column(String(128))
    line: Mapped[int] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(String(64))
    field: Mapped[str | None] = mapped_column(String(128))
    record: Mapped[str | dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    synthetic: Mapped[bool] = mapped_column(Boolean)


class CollectorRecord(Base):
    """A collector pack connected for one organization, and where it has got to (TEL-17)."""

    __tablename__ = "collectors"
    __table_args__ = (
        UniqueConstraint("organization_id", "source_id", name="uq_collectors_org_source"),
        Index("ix_collectors_next_run_at", "next_run_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    name: Mapped[str] = mapped_column(String(100))
    pack_id: Mapped[str] = mapped_column(String(32))
    source_id: Mapped[str] = mapped_column(String(64))
    transport: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean)
    interval_minutes: Mapped[int] = mapped_column(Integer)
    time_zone: Mapped[str] = mapped_column(String(64))
    settings: Mapped[dict[str, str]] = mapped_column(JSON)
    credential_sealed: Mapped[str | None] = mapped_column(String(8192))  # encrypted
    checkpoint: Mapped[datetime | None] = mapped_column(UTCDateTime)
    next_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime)  # running until then
    last_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_success_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_event_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    lag_minutes: Mapped[int | None] = mapped_column(Integer)
    failures: Mapped[int] = mapped_column(Integer)
    last_status: Mapped[str | None] = mapped_column(String(16))
    last_error: Mapped[str | None] = mapped_column(String(255))
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class CollectorRunRecord(Base):
    """One run of a collector. Deleted with it."""

    __tablename__ = "collector_runs"
    __table_args__ = (Index("ix_collector_runs_collector_started", "collector_id", "started_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    collector_id: Mapped[str] = mapped_column(ForeignKey("collectors.id", ondelete="CASCADE"))
    trigger: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    started_at: Mapped[datetime] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    batches: Mapped[int] = mapped_column(Integer)
    failed_batches: Mapped[int] = mapped_column(Integer)
    received: Mapped[int] = mapped_column(Integer)
    accepted: Mapped[int] = mapped_column(Integer)
    duplicates: Mapped[int] = mapped_column(Integer)
    quarantined: Mapped[int] = mapped_column(Integer)
    error_code: Mapped[str | None] = mapped_column(String(32))
    error: Mapped[str | None] = mapped_column(String(255))


class UserRecord(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("email", name="uq_users_email"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    email: Mapped[str] = mapped_column(String(254))
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))
    # Set for enterprise and customer accounts; platform staff belong to no organization.
    organization_id: Mapped[str | None] = mapped_column(ForeignKey("organizations.id"))
    is_active: Mapped[bool] = mapped_column(Boolean)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    # issuer and subject of the identity provider, once they signed in through it (FND-16)
    sso_subject: Mapped[str | None] = mapped_column(String(600), unique=True)
    failed_attempts: Mapped[int] = mapped_column(Integer)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class UnknownSignInRecord(Base):
    """Failed sign-ins for an address that has no account, counted like those of a real account, so
    that the answer does not tell which addresses exist (FND-04). Holds a keyed hash, never the
    address. Never looked at for an account that exists."""

    __tablename__ = "unknown_sign_ins"
    __table_args__ = (Index("ix_unknown_sign_ins_updated_at", "updated_at"),)

    address_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    failed_attempts: Mapped[int] = mapped_column(Integer)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class UserMfaRecord(Base):
    """A user's authenticator-app secret (FND-13). The secret is stored encrypted; it is only
    in force once confirmed_at is set."""

    __tablename__ = "user_mfa"

    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    secret_encrypted: Mapped[str] = mapped_column(String(512))
    confirmed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_step: Mapped[int | None] = mapped_column(Integer)  # the last time step accepted
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class RecoveryCodeRecord(Base):
    """A one-time recovery code, kept only as a keyed hash."""

    __tablename__ = "mfa_recovery_codes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class AuthSessionRecord(Base):
    __tablename__ = "auth_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # signed in through the identity provider: ends sooner, and with the provider's word (FND-16)
    sso: Mapped[bool] = mapped_column(Boolean, default=False)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class RefreshTokenRecord(Base):
    __tablename__ = "refresh_tokens"
    __table_args__ = (UniqueConstraint("token_hash", name="uq_refresh_tokens_token_hash"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("auth_sessions.id", ondelete="CASCADE"))
    token_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class ImportRecord(Base):
    __tablename__ = "imports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    import_type: Mapped[str] = mapped_column(String(32))
    format: Mapped[str] = mapped_column(String(8))
    source_format: Mapped[str] = mapped_column(String(24), server_default="generic")
    source: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(24))
    filename: Mapped[str | None] = mapped_column(String(255))
    file_sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    rows_total: Mapped[int] = mapped_column(Integer)
    created: Mapped[int] = mapped_column(Integer)
    updated: Mapped[int] = mapped_column(Integer)
    unchanged: Mapped[int] = mapped_column(Integer)
    failed: Mapped[int] = mapped_column(Integer)
    neutralized_cells: Mapped[int] = mapped_column(Integer)
    strict: Mapped[bool] = mapped_column(Boolean)
    synthetic: Mapped[bool] = mapped_column(Boolean)
    errors: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    errors_truncated: Mapped[bool] = mapped_column(Boolean)
    created_by: Mapped[str] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime] = mapped_column(UTCDateTime)


class DatasetPurgeRecord(Base):
    """A permanent note that a dataset was deleted, by whom and how much (FND-11).

    It holds counts and a dataset label only, never the deleted values.
    """

    __tablename__ = "dataset_purges"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    kind: Mapped[str] = mapped_column(String(16))
    source: Mapped[str | None] = mapped_column(String(64))
    identities_deleted: Mapped[int] = mapped_column(Integer)
    imports_deleted: Mapped[int] = mapped_column(Integer)
    events_deleted: Mapped[int] = mapped_column(Integer)
    purged_by: Mapped[str] = mapped_column(String(36))
    purged_at: Mapped[datetime] = mapped_column(UTCDateTime)


class HrRecord(Base):
    """One person on an HR roster (IDN-12): what the orphaned-account check needs and no more."""

    __tablename__ = "hr_records"
    __table_args__ = (
        UniqueConstraint("organization_id", "employee_id", name="uq_hr_records_org_employee_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    employee_id: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(255))
    email: Mapped[str | None] = mapped_column(String(255))
    login: Mapped[str | None] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(16))
    start_date: Mapped[datetime | None] = mapped_column(UTCDateTime)
    end_date: Mapped[datetime | None] = mapped_column(UTCDateTime)
    department: Mapped[str | None] = mapped_column(String(100))
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class CorrelationDecisionRecord(Base):
    """An analyst's word that two accounts are, or are not, the same person (IDN-09). Kept as the
    ordered pair (a < b) and deleted with either identity. Read on every correlation run, so an
    unlink stays."""

    __tablename__ = "correlation_decisions"
    __table_args__ = (UniqueConstraint("identity_a", "identity_b", name="uq_correlation_pair"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    identity_a: Mapped[str] = mapped_column(ForeignKey("identities.id", ondelete="CASCADE"))
    identity_b: Mapped[str] = mapped_column(ForeignKey("identities.id", ondelete="CASCADE"))
    decision: Mapped[str] = mapped_column(String(8))  # linked or unlinked
    decided_by: Mapped[str | None] = mapped_column(String(36))
    decided_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AccessLinkRecord(Base):
    """One edge of the privilege graph that is not an identity's own role or permission (IDN-10):
    a group membership, a group's role, or a permission a role carries. An identity member is
    deleted with the identity."""

    __tablename__ = "access_links"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "kind",
            "from_type",
            "from_key",
            "to_key",
            name="uq_access_links_edge",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    kind: Mapped[str] = mapped_column(String(16))
    from_type: Mapped[str] = mapped_column(String(16))
    identity_id: Mapped[str | None] = mapped_column(
        ForeignKey("identities.id", ondelete="CASCADE"), index=True
    )
    from_key: Mapped[str] = mapped_column(
        String(255)
    )  # the identity's id, or the name in lower case
    from_ref: Mapped[str] = mapped_column(String(255))  # what to show
    to_key: Mapped[str] = mapped_column(String(255))
    to_ref: Mapped[str] = mapped_column(String(255))
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class IntegrationRecord(Base):
    """One app, OAuth grant or API key an organization has handed access to (TRM-01). The scopes
    are kept as the source named them; what they mean is worked out when they are read."""

    __tablename__ = "integrations"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "source",
            "external_id",
            name="uq_integrations_org_source_external_id",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    source: Mapped[str] = mapped_column(String(64), index=True)
    external_id: Mapped[str] = mapped_column(String(255))
    vendor: Mapped[str] = mapped_column(String(255), index=True)
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(32))
    owner: Mapped[str | None] = mapped_column(String(255))
    granted_by: Mapped[str | None] = mapped_column(String(255))
    granted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_used: Mapped[datetime | None] = mapped_column(UTCDateTime)
    usage_known: Mapped[bool] = mapped_column(Boolean)
    enabled: Mapped[bool] = mapped_column(Boolean)
    scopes: Mapped[list[str]] = mapped_column(JSON)
    # the scopes it was seen using; None: the source does not report this (TRM-04)
    used_scopes: Mapped[list[str] | None] = mapped_column(JSON(none_as_null=True))
    users: Mapped[list[str]] = mapped_column(JSON)  # accounts that authorised it (TRM-05)
    can_create: Mapped[list[str]] = mapped_column(JSON)  # integrations it can create (TRM-05)
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AuditRecord(Base):
    """One thing that was changed, by whom, with the values before and after (FND-06).

    Append-only: the application has no way to change or delete a row, and the database refuses
    it too (triggers below). The actor is copied in as text, not linked, so deleting or changing
    a user never changes the history. `hash` covers the whole entry (audit/entry.py).
    """

    __tablename__ = "audit_log"
    __table_args__ = (
        Index("ix_audit_log_occurred_at", "occurred_at"),
        {"sqlite_autoincrement": True},
    )

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(36), unique=True)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime)
    organization_id: Mapped[str | None] = mapped_column(String(36), index=True)
    actor_id: Mapped[str | None] = mapped_column(String(36), index=True)
    actor_email: Mapped[str | None] = mapped_column(String(254))
    actor_role: Mapped[str] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(64), index=True)
    before: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    after: Mapped[dict[str, Any] | None] = mapped_column(JSON(none_as_null=True))
    request_id: Mapped[str | None] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


# The same two triggers are in migration 0021, for a migrated database.
APPEND_ONLY_TRIGGERS = (
    "CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END",
)
for _statement in APPEND_ONLY_TRIGGERS:
    event.listen(
        AuditRecord.__table__,
        "after_create",
        DDL(_statement).execute_if(dialect="sqlite"),  # type: ignore[no-untyped-call]
    )
for _statement in PG_APPEND_ONLY_STATEMENTS:
    event.listen(
        AuditRecord.__table__,
        "after_create",
        DDL(_statement).execute_if(dialect="postgresql"),  # type: ignore[no-untyped-call]
    )
for _statement in PG_EVENTS_SEQ_STATEMENTS:
    event.listen(
        EventRecord.__table__,
        "after_create",
        DDL(_statement).execute_if(dialect="postgresql"),  # type: ignore[no-untyped-call]
    )


class IncidentRecord(Base):
    """Alerts worked as one case (TEL-04, RSP-06)."""

    __tablename__ = "incidents"
    __table_args__ = (
        UniqueConstraint("organization_id", "number", name="uq_incidents_org_number"),
        Index("ix_incidents_org_status", "organization_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    number: Mapped[int] = mapped_column(Integer)  # shown as INC-0007
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    base_severity: Mapped[str] = mapped_column(String(16))
    priority: Mapped[int] = mapped_column(Integer)
    entities: Mapped[list[str]] = mapped_column(JSON)
    surfaces: Mapped[list[str]] = mapped_column(JSON)
    labels: Mapped[list[str]] = mapped_column(JSON, default=list)  # e.g. data_extortion (TEL-10)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    compromised_at: Mapped[datetime | None] = mapped_column(UTCDateTime)  # TEL-08
    exfiltrated_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    detected_at: Mapped[datetime] = mapped_column(UTCDateTime)  # its first alert (MTTD, MTTR)
    opened_at: Mapped[datetime] = mapped_column(UTCDateTime)
    contained_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    resolution: Mapped[str | None] = mapped_column(String(2000))
    assignee_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_by: Mapped[str | None] = mapped_column(String(254))  # email; None: correlation
    synthetic: Mapped[bool] = mapped_column(Boolean)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AlertRecord(Base):
    """One episode a detection rule raised, with its duplicates merged in (TEL-09)."""

    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("organization_id", "fingerprint", name="uq_alerts_org_fingerprint"),
        Index("ix_alerts_org_rule_entity", "organization_id", "rule_id", "entity_key"),
        Index("ix_alerts_org_status", "organization_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    fingerprint: Mapped[str] = mapped_column(String(64))  # rule, entity and first event
    rule_id: Mapped[str] = mapped_column(String(40))
    rule_name: Mapped[str] = mapped_column(String(200))
    rule_version: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    technique: Mapped[str] = mapped_column(String(200))
    tactic: Mapped[str | None] = mapped_column(String(32))  # ATT&CK, as the rule says
    entity: Mapped[str] = mapped_column(String(255))
    entity_key: Mapped[str] = mapped_column(String(255))  # lower case, for matching
    correlation_keys: Mapped[list[str]] = mapped_column(JSON)  # e.g. user:ann, device:ws-1
    identity_id: Mapped[str | None] = mapped_column(
        ForeignKey("identities.id", ondelete="SET NULL")
    )
    surfaces: Mapped[list[str]] = mapped_column(JSON)
    sources: Mapped[list[str]] = mapped_column(JSON)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime)
    # When the attack began, as far as this alert can tell: `first_seen` may be the owner's own
    # sign-in, or the normal activity a baseline compares with (TEL-08).
    onset_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    fired_at: Mapped[datetime] = mapped_column(UTCDateTime)
    detected_at: Mapped[datetime] = mapped_column(UTCDateTime)
    event_count: Mapped[int] = mapped_column(Integer)
    occurrences: Mapped[int] = mapped_column(Integer)
    event_ids: Mapped[list[str]] = mapped_column(JSON)
    message: Mapped[str] = mapped_column(String(1000))
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON)
    priority: Mapped[int] = mapped_column(Integer)
    priority_reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16))
    status_reason: Mapped[str | None] = mapped_column(String(500))
    status_at: Mapped[datetime | None] = mapped_column(UTCDateTime)  # when a person last set it
    incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), index=True
    )
    synthetic: Mapped[bool] = mapped_column(Boolean)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class IncidentActivityRecord(Base):
    """What happened to an incident, in order: notes, moves, assignments (RSP-06)."""

    __tablename__ = "incident_activity"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(36), unique=True)
    organization_id: Mapped[str] = _organization()
    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    at: Mapped[datetime] = mapped_column(UTCDateTime)
    kind: Mapped[str] = mapped_column(String(16))
    text: Mapped[str] = mapped_column(String(5000))
    author_email: Mapped[str | None] = mapped_column(String(254))


class IncidentEvidenceRecord(Base):
    """An event kept with an incident: a short copy, so it can still be read if events age out."""

    __tablename__ = "incident_evidence"
    __table_args__ = (
        UniqueConstraint("incident_id", "event_id", name="uq_incident_evidence_event"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"))
    event_id: Mapped[str] = mapped_column(String(36))
    ts: Mapped[datetime] = mapped_column(UTCDateTime)
    source_type: Mapped[str] = mapped_column(String(32))
    source_id: Mapped[str] = mapped_column(String(128))
    surface: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16))
    actor: Mapped[str] = mapped_column(String(255))
    target: Mapped[str | None] = mapped_column(String(255))
    note: Mapped[str | None] = mapped_column(String(500))
    added_by: Mapped[str | None] = mapped_column(String(254))
    added_at: Mapped[datetime] = mapped_column(UTCDateTime)


class SupplyProjectRecord(Base):
    """An application or build whose dependency list was sent in (TRM-07)."""

    __tablename__ = "supply_projects"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_supply_projects_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    name: Mapped[str] = mapped_column(String(120))
    manifest: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(16))
    owner: Mapped[str | None] = mapped_column(String(255))
    # What the file said that is not in the list. Without it "not found" would read as "not used".
    problems: Mapped[list[dict[str, Any]]] = mapped_column(JSON)  # the first 100
    problem_count: Mapped[int] = mapped_column(Integer)
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class SupplyPackageRecord(Base):
    """One package of an application, at its shortest path from the top (TRM-07)."""

    __tablename__ = "supply_packages"
    __table_args__ = (Index("ix_supply_packages_name", "ecosystem", "name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    project_id: Mapped[str] = mapped_column(
        ForeignKey("supply_projects.id", ondelete="CASCADE"), index=True
    )
    ecosystem: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(214))  # as the ecosystem compares names
    version: Mapped[str | None] = mapped_column(String(64))
    requirement: Mapped[str] = mapped_column(String(255))
    pinned: Mapped[bool] = mapped_column(Boolean)
    direct: Mapped[bool] = mapped_column(Boolean)
    dev: Mapped[bool] = mapped_column(Boolean)
    depth: Mapped[int] = mapped_column(Integer)
    path: Mapped[list[str]] = mapped_column(JSON)
    install_script: Mapped[bool] = mapped_column(
        Boolean, default=False
    )  # runs code when installed (TRM-09)
    package_host: Mapped[str | None] = mapped_column(String(255))  # host it came from, when known


class SupplyChangeRecord(Base):
    """A package that is new, or changed, since the last list of the application (TRM-09)."""

    __tablename__ = "supply_changes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    project_id: Mapped[str] = mapped_column(
        ForeignKey("supply_projects.id", ondelete="CASCADE"), index=True
    )
    ecosystem: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(214))
    kind: Mapped[str] = mapped_column(String(16))  # new, version_changed
    from_version: Mapped[str | None] = mapped_column(String(64))
    to_version: Mapped[str | None] = mapped_column(String(64))
    at: Mapped[datetime] = mapped_column(UTCDateTime)


class ReferenceEntryRecord(Base):
    """One value on a list the rules compare against: an approved tool, a planned change (TEL-05).
    Stored in lower case. `*` at the end matches any ending."""

    __tablename__ = "reference_entries"
    __table_args__ = (Index("ix_reference_entries_org_list", "organization_id", "list_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    list_name: Mapped[str] = mapped_column(String(40))
    value: Mapped[str] = mapped_column(String(255))
    scope: Mapped[str | None] = mapped_column(String(255))  # a host; None: everywhere
    starts_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    ends_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    note: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[str | None] = mapped_column(String(254))
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class InfraAssetRecord(Base):
    """A hypervisor, VPN or edge device (TRM-12)."""

    __tablename__ = "infra_assets"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_infra_assets_org_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(16))
    vendor: Mapped[str | None] = mapped_column(String(120))
    product: Mapped[str | None] = mapped_column(String(120))
    version: Mapped[str | None] = mapped_column(String(64))
    address: Mapped[str | None] = mapped_column(String(255))
    owner: Mapped[str | None] = mapped_column(String(255))
    environment: Mapped[str | None] = mapped_column(String(64))
    internet_facing: Mapped[bool] = mapped_column(Boolean)
    log_source_id: Mapped[str | None] = mapped_column(String(128))
    known_exploited: Mapped[list[str]] = mapped_column(JSON)
    controls: Mapped[list[str]] = mapped_column(JSON)
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class PersonRecord(Base):
    """A candidate or contractor (IDN-13). Device, phone, payment account and resume are kept only
    as keyed fingerprints: enough to see that two people share one, not to read it."""

    __tablename__ = "people"
    __table_args__ = (UniqueConstraint("organization_id", "reference", name="uq_people_org_ref"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    reference: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(255))
    kind: Mapped[str] = mapped_column(String(16))
    claimed_country: Mapped[str | None] = mapped_column(String(2))
    seen_country: Mapped[str | None] = mapped_column(String(2))  # from the address they used
    timezone: Mapped[str | None] = mapped_column(String(64))
    uses_vpn: Mapped[bool | None] = mapped_column(Boolean)  # None: not known
    device_fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    phone_fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    payment_fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    resume_fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    review: Mapped[str] = mapped_column(String(16))
    review_note: Mapped[str | None] = mapped_column(String(500))
    reviewed_by: Mapped[str | None] = mapped_column(String(254))
    reviewed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    synthetic: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class SimulatedTargetRecord(Base):
    """An account, grant, key, host or address of the simulated systems that containment acts on
    (RSP-02). No real system is behind it."""

    __tablename__ = "simulated_targets"
    __table_args__ = (
        UniqueConstraint("organization_id", "kind", "ref", name="uq_simulated_targets_ref"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    kind: Mapped[str] = mapped_column(String(16))
    ref: Mapped[str] = mapped_column(String(255))
    state: Mapped[dict[str, Any]] = mapped_column(JSON)
    changed_by_run: Mapped[str | None] = mapped_column(String(16))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class PlaybookRunRecord(Base):
    """One run of a playbook (RSP-01, RSP-03)."""

    __tablename__ = "playbook_runs"
    __table_args__ = (
        UniqueConstraint("organization_id", "number", name="uq_playbook_runs_org_number"),
        Index("ix_playbook_runs_org_status", "organization_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    number: Mapped[int] = mapped_column(Integer)  # shown as RUN-0003
    playbook_id: Mapped[str] = mapped_column(String(40))
    playbook_name: Mapped[str] = mapped_column(String(120))
    playbook_version: Mapped[str] = mapped_column(String(64))
    incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), index=True
    )
    dry_run: Mapped[bool] = mapped_column(Boolean)
    # acts on real systems instead of the simulated ones (RSP-10)
    live: Mapped[bool] = mapped_column(Boolean, default=False)
    started_by_rule: Mapped[bool] = mapped_column(Boolean)
    status: Mapped[str] = mapped_column(String(20))
    affected: Mapped[int] = mapped_column(Integer)
    blocked_reasons: Mapped[list[str]] = mapped_column(JSON)
    requested_by: Mapped[str | None] = mapped_column(String(254))
    decided_by: Mapped[str | None] = mapped_column(String(254))
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    decision_reason: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    synthetic: Mapped[bool] = mapped_column(Boolean)


class RunActionRecord(Base):
    """One step of a run, with the state before and after it (RSP-04)."""

    __tablename__ = "run_actions"
    __table_args__ = (UniqueConstraint("run_id", "position", name="uq_run_actions_position"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    run_id: Mapped[str] = mapped_column(ForeignKey("playbook_runs.id", ondelete="CASCADE"))
    position: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(40))
    target_kind: Mapped[str] = mapped_column(String(16))
    target: Mapped[str | None] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(500))
    before: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    after: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    reversible: Mapped[bool] = mapped_column(Boolean)
    rollback: Mapped[str] = mapped_column(String(16))
    rollback_reason: Mapped[str | None] = mapped_column(String(500))
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class ElevationRecord(Base):
    """A request for a privileged role for a limited time (IDN-14)."""

    __tablename__ = "elevations"
    __table_args__ = (Index("ix_elevations_org_status", "organization_id", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    identity_id: Mapped[str | None] = mapped_column(
        ForeignKey("identities.id", ondelete="SET NULL")
    )
    identity_name: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(255))
    scope: Mapped[str] = mapped_column(String(255))
    reason: Mapped[str] = mapped_column(String(500))
    duration_minutes: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16))
    requester_id: Mapped[str | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    requested_by: Mapped[str] = mapped_column(String(254))
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime)
    decided_by: Mapped[str | None] = mapped_column(String(254))
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    decision_reason: Mapped[str | None] = mapped_column(String(500))
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    grant_id: Mapped[str | None] = mapped_column(String(36))  # the role grant it made
    synthetic: Mapped[bool] = mapped_column(Boolean)


class VerificationRecord(Base):
    """A sensitive request that must be confirmed through a second channel (RSP-08)."""

    __tablename__ = "verifications"
    __table_args__ = (Index("ix_verifications_org_status", "organization_id", "status"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    request_type: Mapped[str] = mapped_column(String(24))
    subject: Mapped[str] = mapped_column(String(255))
    requested_via: Mapped[str] = mapped_column(String(16))
    note: Mapped[str | None] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(16))
    channel: Mapped[str | None] = mapped_column(String(16))
    evidence: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[str] = mapped_column(String(254))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    completed_by: Mapped[str | None] = mapped_column(String(254))
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    synthetic: Mapped[bool] = mapped_column(Boolean)


class PlatformSettingRecord(Base):
    """A setting an administrator changed in the app (UI-12). It wins over the environment."""

    __tablename__ = "platform_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON)
    updated_by: Mapped[str] = mapped_column(String(254))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class LiveConnectionRecord(Base):
    """A real system that approved actions may reach (RSP-10). Off until switched on."""

    __tablename__ = "live_connections"
    __table_args__ = (
        UniqueConstraint("organization_id", "kind", name="uq_live_connections_org_kind"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(120))
    enabled: Mapped[bool] = mapped_column(Boolean)
    settings: Mapped[dict[str, str]] = mapped_column(JSON)
    credential_sealed: Mapped[str] = mapped_column(String(8192))  # encrypted
    checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    problem: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[str] = mapped_column(String(254))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class BackgroundJobRecord(Base):
    """A durable unit of work run by an out-of-process background worker (PLT-09)."""

    __tablename__ = "background_jobs"
    __table_args__ = (
        UniqueConstraint("organization_id", "idempotency_key", name="uq_background_jobs_org_key"),
        Index("ix_background_jobs_claim", "status", "lease_until", "created_at"),
        Index("ix_background_jobs_org_created", "organization_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    kind: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(16), index=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(128))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    error: Mapped[str | None] = mapped_column(String(500))
    worker_id: Mapped[str | None] = mapped_column(String(64))
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    attempts: Mapped[int] = mapped_column(Integer)
    max_attempts: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class IdentityRiskSnapshotRecord(Base):
    """Pre-computed risk score and findings for one identity (PLT-10)."""

    __tablename__ = "identity_risk_snapshots"
    __table_args__ = (Index("ix_identity_risk_snapshots_org_score", "organization_id", "score"),)

    identity_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("identities.id", ondelete="CASCADE"), primary_key=True
    )
    organization_id: Mapped[str] = _organization()
    score: Mapped[int] = mapped_column(Integer)
    level: Mapped[str] = mapped_column(String(16))
    top_category: Mapped[str | None] = mapped_column(String(32))
    top_reason: Mapped[str | None] = mapped_column(String(500))
    contributions: Mapped[list[dict[str, Any]]] = mapped_column(JSON)
    no_data: Mapped[list[str]] = mapped_column(JSON)
    weights_hash: Mapped[str] = mapped_column(String(64))
    computed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    stale: Mapped[bool] = mapped_column(Boolean)


class OrganizationRiskSnapshotRecord(Base):
    """Pre-computed risk summary for one organization (PLT-10)."""

    __tablename__ = "organization_risk_snapshots"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    identities: Mapped[int] = mapped_column(Integer)
    score: Mapped[int | None] = mapped_column(Integer)
    by_level: Mapped[dict[str, int]] = mapped_column(JSON)
    at_risk: Mapped[int] = mapped_column(Integer)
    at_risk_percent: Mapped[float | None] = mapped_column(Float)
    by_category: Mapped[dict[str, int]] = mapped_column(JSON)
    weights_hash: Mapped[str] = mapped_column(String(64))
    computed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    stale: Mapped[bool] = mapped_column(Boolean)


class EncryptionKeyRecord(Base):
    """A versioned Data Encryption Key wrapped by a local/Vault/KMS KEK (FND-21)."""

    __tablename__ = "encryption_keys"
    __table_args__ = (
        UniqueConstraint("purpose", "version", name="uq_encryption_keys_purpose_version"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    version: Mapped[int] = mapped_column(Integer)
    purpose: Mapped[str] = mapped_column(String(32), index=True)
    status: Mapped[str] = mapped_column(String(16), index=True)
    provider: Mapped[str] = mapped_column(String(32))
    kek_ref: Mapped[str] = mapped_column(String(255))
    wrapped_key: Mapped[str] = mapped_column(String(4096))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    rotated_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_by: Mapped[str | None] = mapped_column(String(254))


class BackupRunRecord(Base):
    """History of managed database backups and automated restore checks (PLT-08)."""

    __tablename__ = "backup_runs"
    __table_args__ = (Index("ix_backup_runs_created_at", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    archive_path: Mapped[str] = mapped_column(String(512))
    encrypted: Mapped[bool] = mapped_column(Boolean)
    key_version: Mapped[int | None] = mapped_column(Integer)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64))
    dialect: Mapped[str] = mapped_column(String(32))
    alembic_revision: Mapped[str | None] = mapped_column(String(64))
    row_counts: Mapped[dict[str, int]] = mapped_column(JSON)
    total_rows: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16))
    error: Mapped[str | None] = mapped_column(String(500))
    restore_tested: Mapped[bool] = mapped_column(Boolean)
    restore_tested_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    restore_status: Mapped[str | None] = mapped_column(String(16))
    restore_error: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[str | None] = mapped_column(String(254))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class OrganizationPolicyRecord(Base):
    """Per-organization access policy: IP allowlist, session cap, required MFA (FND-24)."""

    __tablename__ = "organization_policies"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    ip_allowlist: Mapped[list[str]] = mapped_column(JSON)
    session_max_hours: Mapped[int | None] = mapped_column(Integer)
    access_token_minutes: Mapped[int | None] = mapped_column(Integer)
    require_mfa: Mapped[bool] = mapped_column(Boolean)
    updated_by: Mapped[str | None] = mapped_column(String(254))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class AuditExportTargetRecord(Base):
    """A customer SIEM destination for incremental audit log export (FND-25)."""

    __tablename__ = "audit_export_targets"
    __table_args__ = (
        UniqueConstraint("organization_id", "name", name="uq_audit_export_targets_org_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(24))  # webhook | jsonl_file
    url: Mapped[str] = mapped_column(String(512))
    secret_sealed: Mapped[str | None] = mapped_column(String(4096))  # encrypted HMAC secret
    format: Mapped[str] = mapped_column(String(16))  # json | cef
    enabled: Mapped[bool] = mapped_column(Boolean)
    last_seq: Mapped[int] = mapped_column(BigInteger)
    last_exported_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[str | None] = mapped_column(String(254))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class RetentionPolicyRecord(Base):
    """Per-organization data retention windows and last purge counts (FND-26)."""

    __tablename__ = "retention_policies"

    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    events_days: Mapped[int | None] = mapped_column(Integer)
    alerts_days: Mapped[int | None] = mapped_column(Integer)
    incidents_days: Mapped[int | None] = mapped_column(Integer)
    quarantine_days: Mapped[int | None] = mapped_column(Integer)
    jobs_days: Mapped[int | None] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean)
    last_run_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_deleted: Mapped[dict[str, int] | None] = mapped_column(JSON(none_as_null=True))
    updated_by: Mapped[str | None] = mapped_column(String(254))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class UserPasskeyRecord(Base):
    """A FIDO2/WebAuthn passkey registered to a user account (FND-23)."""

    __tablename__ = "user_passkeys"
    __table_args__ = (UniqueConstraint("credential_id", name="uq_user_passkeys_credential_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    credential_id: Mapped[str] = mapped_column(String(512))
    public_key_pem: Mapped[str] = mapped_column(String(2048))
    algorithm: Mapped[int] = mapped_column(Integer)
    sign_count: Mapped[int] = mapped_column(BigInteger)
    name: Mapped[str] = mapped_column(String(120))
    aaguid: Mapped[str | None] = mapped_column(String(36))
    transports: Mapped[list[str]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class WebAuthnChallengeRecord(Base):
    """A single-use, time-bounded WebAuthn registration or sign-in challenge (FND-23)."""

    __tablename__ = "webauthn_challenges"
    __table_args__ = (UniqueConstraint("challenge", name="uq_webauthn_challenges_challenge"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str | None] = mapped_column(String(36), index=True)
    kind: Mapped[str] = mapped_column(String(16))  # register | authenticate
    challenge: Mapped[str] = mapped_column(String(128))
    rp_id: Mapped[str] = mapped_column(String(255))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class SamlProviderRecord(Base):
    """Per-organization SAML 2.0 Identity Provider configuration (FND-22)."""

    __tablename__ = "saml_providers"
    __table_args__ = (
        UniqueConstraint("organization_id", name="uq_saml_providers_organization_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    entity_id: Mapped[str] = mapped_column(String(512))
    sso_url: Mapped[str] = mapped_column(String(512))
    idp_cert_pem: Mapped[str] = mapped_column(String(4096))
    sp_entity_id: Mapped[str] = mapped_column(String(512))
    acs_url: Mapped[str] = mapped_column(String(512))
    attribute_email: Mapped[str] = mapped_column(String(120))
    attribute_groups: Mapped[str] = mapped_column(String(120))
    role_map: Mapped[dict[str, str]] = mapped_column(JSON)
    enabled: Mapped[bool] = mapped_column(Boolean)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)


class SamlAssertionUsedRecord(Base):
    """Consumed SAML Assertion IDs to prevent assertion replay attacks (FND-22)."""

    __tablename__ = "saml_assertions_used"

    assertion_id: Mapped[str] = mapped_column(String(255), primary_key=True)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)


class ScimTokenRecord(Base):
    """Hashed bearer token granting SCIM 2.0 directory sync for one organization (FND-22)."""

    __tablename__ = "scim_tokens"
    __table_args__ = (UniqueConstraint("token_hash", name="uq_scim_tokens_token_hash"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    name: Mapped[str] = mapped_column(String(120))
    token_hash: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_by: Mapped[str | None] = mapped_column(String(254))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class ApiKeyRecord(Base):
    """A scoped, expiring API key for log push and automated integrations (FND-27)."""

    __tablename__ = "api_keys"
    __table_args__ = (UniqueConstraint("key_hash", name="uq_api_keys_key_hash"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    name: Mapped[str] = mapped_column(String(120))
    prefix: Mapped[str] = mapped_column(String(24), index=True)
    key_hash: Mapped[str] = mapped_column(String(64))
    scopes: Mapped[list[str]] = mapped_column(JSON)
    allowed_sources: Mapped[list[str]] = mapped_column(JSON)
    ip_allowlist: Mapped[list[str]] = mapped_column(JSON)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    use_count: Mapped[int] = mapped_column(BigInteger)
    created_by: Mapped[str | None] = mapped_column(String(254))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class RawLogObjectRecord(Base):
    """Metadata for a raw log batch archived in S3-compatible or local object storage (PLT-15)."""

    __tablename__ = "raw_log_objects"
    __table_args__ = (
        UniqueConstraint("object_key", name="uq_raw_log_objects_object_key"),
        Index("ix_raw_log_objects_org_created", "organization_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = _organization()
    source_id: Mapped[str] = mapped_column(String(128), index=True)
    parser: Mapped[str] = mapped_column(String(32))
    object_key: Mapped[str] = mapped_column(String(512))
    backend: Mapped[str] = mapped_column(String(16))
    bucket: Mapped[str | None] = mapped_column(String(128))
    encrypted: Mapped[bool] = mapped_column(Boolean)
    key_version: Mapped[int | None] = mapped_column(Integer)
    raw_bytes: Mapped[int] = mapped_column(BigInteger)
    stored_bytes: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str | None] = mapped_column(String(254))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
