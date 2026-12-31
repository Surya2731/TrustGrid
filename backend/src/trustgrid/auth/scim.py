"""SCIM 2.0 (RFC 7643 / 7644) automated directory provisioning & deprovisioning (FND-22).

Security invariants:
  * Every SCIM bearer token is hashed with SHA-256 and strictly bound to ONE ``organization_id``.
  * SCIM can only create or modify tenant accounts (``customer`` / ``enterprise``) inside its own
    organization; it can never read, alter, or create platform staff or another tenant's accounts.
  * Setting ``active=false`` (via PUT, PATCH, or DELETE) immediately revokes all active
    ``auth_sessions`` for that user so deprovisioned employees lose access instantly.
"""

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgrid.audit.recorder import AuditActor, record
from trustgrid.auth.users import create_user, normalize_email
from trustgrid.core.errors import (
    ConflictError,
    InvalidRequestError,
    NotFoundError,
    UnauthorizedError,
)
from trustgrid.core.logging import get_logger
from trustgrid.db.auth_repository import AuthSessionRepository
from trustgrid.db.models import OrganizationRecord, ScimTokenRecord, UserRecord
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.user import Role

log = get_logger("trustgrid.auth.scim")

SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

_FILTER_USERNAME = re.compile(r'^userName\s+eq\s+"([^"]+)"$', re.IGNORECASE)
_FILTER_ACTIVE = re.compile(r"^active\s+eq\s+(true|false)$", re.IGNORECASE)


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ScimTokenInfo:
    id: str
    organization_id: str
    name: str
    enabled: bool
    last_used_at: datetime | None
    created_by: str | None
    created_at: datetime


@dataclass(frozen=True)
class ScimAuthContext:
    organization_id: str
    token_id: str
    token_name: str

    def as_actor(self) -> AuditActor:
        return AuditActor(self.token_id, f"scim:{self.token_name}", "system")


def _token_info(row: ScimTokenRecord) -> ScimTokenInfo:
    return ScimTokenInfo(
        id=row.id,
        organization_id=row.organization_id,
        name=row.name,
        enabled=bool(row.enabled),
        last_used_at=row.last_used_at,
        created_by=row.created_by,
        created_at=row.created_at,
    )


def create_scim_token(
    session: Session, organization_id: str, name: str, *, created_by: str | None
) -> tuple[ScimTokenInfo, str]:
    """Create a SCIM bearer token scoped to ``organization_id``. Raw token is returned ONCE."""
    scope_session(session, organization_id)
    raw = "tg_scim_" + secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    row = ScimTokenRecord(
        id=str(uuid4()),
        organization_id=organization_id,
        name=name.strip(),
        token_hash=_hash_token(raw),
        enabled=True,
        last_used_at=None,
        created_by=created_by,
        created_at=now,
    )
    session.add(row)
    session.flush()
    return _token_info(row), raw


def list_scim_tokens(session: Session, organization_id: str) -> list[ScimTokenInfo]:
    scope_session(session, organization_id)
    rows = session.scalars(
        select(ScimTokenRecord)
        .where(ScimTokenRecord.organization_id == organization_id)
        .order_by(ScimTokenRecord.created_at.desc())
    ).all()
    return [_token_info(r) for r in rows]


def revoke_scim_token(session: Session, organization_id: str, token_id: str) -> ScimTokenInfo:
    scope_session(session, organization_id)
    row = session.scalar(
        select(ScimTokenRecord).where(
            ScimTokenRecord.id == token_id,
            ScimTokenRecord.organization_id == organization_id,
        )
    )
    if row is None:
        raise NotFoundError("SCIM token not found")
    row.enabled = False
    session.flush()
    return _token_info(row)


def authenticate_scim_token(session: Session, raw_token: str) -> ScimAuthContext:
    """Validate a SCIM bearer token and scope the DB session strictly to its organization."""
    if not raw_token:
        raise UnauthorizedError("SCIM bearer token required")
    digest = _hash_token(raw_token)
    scope_session(session, None)
    row = session.scalar(select(ScimTokenRecord).where(ScimTokenRecord.token_hash == digest))
    if row is None or not row.enabled or not hmac.compare_digest(row.token_hash, digest):
        raise UnauthorizedError("Invalid or revoked SCIM token")
    org = session.get(OrganizationRecord, row.organization_id)
    if org is None or not org.active:
        raise UnauthorizedError("Organization is not active")
    row.last_used_at = datetime.now(UTC)
    session.flush()
    scope_session(session, row.organization_id)
    return ScimAuthContext(
        organization_id=row.organization_id,
        token_id=row.id,
        token_name=row.name,
    )


def _scim_role_from_payload(roles: Any) -> Role:
    """Map SCIM roles to safe tenant roles only (never platform staff roles)."""
    if isinstance(roles, list):
        for item in roles:
            val = item.get("value") if isinstance(item, dict) else item
            if isinstance(val, str) and val.strip().lower() == Role.ENTERPRISE.value:
                return Role.ENTERPRISE
    return Role.CUSTOMER


def scim_user_resource(row: UserRecord) -> dict[str, Any]:
    return {
        "schemas": [SCIM_USER_SCHEMA],
        "id": row.id,
        "userName": row.email,
        "emails": [{"value": row.email, "primary": True}],
        "active": bool(row.is_active),
        "roles": [{"value": row.role, "primary": True}],
        "meta": {
            "resourceType": "User",
            "created": row.created_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "lastModified": row.updated_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        },
    }


def scim_list_users(
    session: Session,
    ctx: ScimAuthContext,
    *,
    filter_expr: str | None = None,
    start_index: int = 1,
    count: int = 100,
) -> dict[str, Any]:
    stmt = select(UserRecord).where(UserRecord.organization_id == ctx.organization_id)
    if filter_expr:
        cleaned = filter_expr.strip()
        m_user = _FILTER_USERNAME.fullmatch(cleaned)
        m_active = _FILTER_ACTIVE.fullmatch(cleaned)
        if m_user:
            stmt = stmt.where(UserRecord.email == m_user.group(1).strip().lower())
        elif m_active:
            stmt = stmt.where(UserRecord.is_active.is_(m_active.group(1).lower() == "true"))
        else:
            raise InvalidRequestError(
                'Unsupported SCIM filter (use userName eq "..." or active eq true|false)'
            )
    rows = list(session.scalars(stmt.order_by(UserRecord.created_at.asc())).all())
    total = len(rows)
    offset = max(0, start_index - 1)
    page = rows[offset : offset + max(1, min(count, 200))]
    return {
        "schemas": [SCIM_LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": len(page),
        "Resources": [scim_user_resource(r) for r in page],
    }


def scim_get_user(session: Session, ctx: ScimAuthContext, user_id: str) -> dict[str, Any]:
    row = session.scalar(
        select(UserRecord).where(
            UserRecord.id == user_id,
            UserRecord.organization_id == ctx.organization_id,
        )
    )
    if row is None:
        raise NotFoundError("User not found")
    return scim_user_resource(row)


def scim_create_user(
    session: Session, ctx: ScimAuthContext, payload: dict[str, Any]
) -> dict[str, Any]:
    raw_email = str(payload.get("userName") or "").strip()
    if not raw_email and isinstance(payload.get("emails"), list) and payload["emails"]:
        first = payload["emails"][0]
        raw_email = str(first.get("value") if isinstance(first, dict) else first).strip()
    try:
        email = normalize_email(raw_email)
    except ValueError as err:
        raise InvalidRequestError(str(err)) from None

    role = _scim_role_from_payload(payload.get("roles"))
    active = bool(payload.get("active", True))
    account = create_user(
        session,
        email,
        secrets.token_urlsafe(32),
        role,
        ctx.organization_id,
    )
    row = session.get(UserRecord, account.id)
    if row is None:
        raise NotFoundError("User not found")
    if not active:
        row.is_active = False
        row.updated_at = datetime.now(UTC)
        session.flush()
    record(
        session,
        "scim.user_created",
        target_type="user",
        target_id=row.id,
        after={"email": row.email, "role": row.role, "active": row.is_active},
        organization_id=ctx.organization_id,
        actor=ctx.as_actor(),
    )
    session.commit()
    return scim_user_resource(row)


def _apply_user_update(
    session: Session,
    ctx: ScimAuthContext,
    row: UserRecord,
    *,
    email: str | None = None,
    role: Role | None = None,
    active: bool | None = None,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    before = {"email": row.email, "role": row.role, "active": row.is_active}
    if email is not None:
        try:
            normalized = normalize_email(email)
        except ValueError as err:
            raise InvalidRequestError(str(err)) from None
        if normalized != row.email:
            clash = session.scalar(select(UserRecord.id).where(UserRecord.email == normalized))
            if clash is not None:
                raise ConflictError("That email address is already in use")
            row.email = normalized
    if role is not None:
        row.role = role.value
    sessions_revoked = False
    if active is not None:
        row.is_active = active
        if not active:
            AuthSessionRepository(session).revoke_all_for_user(row.id, now)
            sessions_revoked = True
    row.updated_at = now
    session.flush()
    record(
        session,
        "scim.user_updated",
        target_type="user",
        target_id=row.id,
        before=before,
        after={
            "email": row.email,
            "role": row.role,
            "active": row.is_active,
            "sessions_revoked": sessions_revoked,
        },
        organization_id=ctx.organization_id,
        actor=ctx.as_actor(),
    )
    session.commit()
    return scim_user_resource(row)


def scim_replace_user(
    session: Session, ctx: ScimAuthContext, user_id: str, payload: dict[str, Any]
) -> dict[str, Any]:
    row = session.scalar(
        select(UserRecord).where(
            UserRecord.id == user_id,
            UserRecord.organization_id == ctx.organization_id,
        )
    )
    if row is None:
        raise NotFoundError("User not found")
    return _apply_user_update(
        session,
        ctx,
        row,
        email=str(payload["userName"]) if "userName" in payload else None,
        role=_scim_role_from_payload(payload.get("roles")) if "roles" in payload else None,
        active=bool(payload["active"]) if "active" in payload else None,
    )


def scim_patch_user(
    session: Session, ctx: ScimAuthContext, user_id: str, operations: list[dict[str, Any]]
) -> dict[str, Any]:
    row = session.scalar(
        select(UserRecord).where(
            UserRecord.id == user_id,
            UserRecord.organization_id == ctx.organization_id,
        )
    )
    if row is None:
        raise NotFoundError("User not found")
    new_email: str | None = None
    new_role: Role | None = None
    new_active: bool | None = None
    for op in operations:
        verb = str(op.get("op", "replace")).strip().lower()
        if verb not in ("replace", "add"):
            raise InvalidRequestError(f"Unsupported SCIM patch operation: {verb}")
        path = str(op.get("path") or "").strip().lower()
        val = op.get("value")
        if not path and isinstance(val, dict):
            if "active" in val:
                new_active = bool(val["active"])
            if "userName" in val:
                new_email = str(val["userName"])
            if "roles" in val:
                new_role = _scim_role_from_payload(val["roles"])
        elif path == "active":
            new_active = bool(val)
        elif path == "username":
            new_email = str(val)
        elif path == "roles":
            new_role = _scim_role_from_payload(val)
    return _apply_user_update(session, ctx, row, email=new_email, role=new_role, active=new_active)


def scim_delete_user(session: Session, ctx: ScimAuthContext, user_id: str) -> None:
    row = session.scalar(
        select(UserRecord).where(
            UserRecord.id == user_id,
            UserRecord.organization_id == ctx.organization_id,
        )
    )
    if row is None:
        raise NotFoundError("User not found")
    now = datetime.now(UTC)
    row.is_active = False
    row.updated_at = now
    AuthSessionRepository(session).revoke_all_for_user(row.id, now)
    record(
        session,
        "scim.user_deactivated",
        target_type="user",
        target_id=row.id,
        after={"active": False, "sessions_revoked": True},
        organization_id=ctx.organization_id,
        actor=ctx.as_actor(),
    )
    session.commit()
