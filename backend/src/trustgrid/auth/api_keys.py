"""Scoped, expiring API keys for log shippers and automated integrations (FND-27).

Security invariants:
  * Raw keys (``tgk_live_<random>``) are returned ONCE on creation or rotation and never stored.
  * Stored as SHA-256 hex digest and verified in constant time with ``hmac.compare_digest``.
  * Every key has a mandatory expiry (1..365 days), explicit narrow scopes, optional source_id
    allowlist, and optional per-key CIDR allowlist (in addition to the org IP allowlist, FND-24).
  * Every authenticated key strictly scopes the DB session to its single ``organization_id``.
"""

import hashlib
import hmac
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.requests import Request

from trustgrid.audit.recorder import AuditActor
from trustgrid.auth.policy import PolicyRepository, ip_is_allowed, validate_ip_allowlist
from trustgrid.core.errors import (
    ForbiddenError,
    InvalidRequestError,
    IpNotAllowedError,
    NotFoundError,
    UnauthorizedError,
)
from trustgrid.core.logging import get_logger
from trustgrid.db.models import ApiKeyRecord, OrganizationRecord
from trustgrid.db.tenancy import scope_session

log = get_logger("trustgrid.auth.api_keys")

KEY_PREFIX_TAG = "tgk_live_"
MAX_EXPIRY_DAYS = 365
_SAFE_SOURCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")

ALLOWED_SCOPES: frozenset[str] = frozenset(
    {
        "logs:push",
        "events:read",
        "identities:read",
        "alerts:read",
        "incidents:read",
        "audit:export",
        "raw_logs:read",
        "raw_logs:write",
    }
)


def _hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ApiKeyInfo:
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


@dataclass(frozen=True)
class ApiKeyContext:
    key_id: str
    organization_id: str
    name: str
    prefix: str
    scopes: frozenset[str]
    allowed_sources: frozenset[str]
    expires_at: datetime

    def as_actor(self) -> AuditActor:
        return AuditActor(self.key_id, f"apikey:{self.prefix}", "system")


def _info(row: ApiKeyRecord) -> ApiKeyInfo:
    return ApiKeyInfo(
        id=row.id,
        organization_id=row.organization_id,
        name=row.name,
        prefix=row.prefix,
        scopes=list(row.scopes or []),
        allowed_sources=list(row.allowed_sources or []),
        ip_allowlist=list(row.ip_allowlist or []),
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
        last_used_at=row.last_used_at,
        use_count=int(row.use_count),
        created_by=row.created_by,
        created_at=row.created_at,
    )


def validate_scopes(scopes: Sequence[str]) -> list[str]:
    if not scopes:
        raise InvalidRequestError("At least one scope must be granted to an API key")
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in scopes:
        val = raw.strip()
        if val not in ALLOWED_SCOPES:
            raise InvalidRequestError(
                f"Unknown API key scope {val!r}; allowed: {', '.join(sorted(ALLOWED_SCOPES))}"
            )
        if val not in seen:
            seen.add(val)
            cleaned.append(val)
    return cleaned


def validate_allowed_sources(sources: Sequence[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in sources:
        val = raw.strip()
        if not val or not _SAFE_SOURCE.fullmatch(val):
            raise InvalidRequestError(f"Invalid source_id in allowed_sources: {raw!r}")
        if val not in seen:
            seen.add(val)
            cleaned.append(val)
    return cleaned


def extract_api_key_from_request(request: Request) -> str | None:
    """Read an API key from ``X-API-Key`` or ``Authorization: Bearer tgk_live_...``."""
    direct = request.headers.get("X-API-Key")
    if direct and direct.strip():
        return direct.strip()
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        candidate = auth[7:].strip()
        if candidate.startswith(KEY_PREFIX_TAG):
            return candidate
    return None


def create_api_key(
    session: Session,
    organization_id: str,
    *,
    name: str,
    scopes: Sequence[str],
    expires_in_days: int = 90,
    allowed_sources: Sequence[str] = (),
    ip_allowlist: Sequence[str] = (),
    created_by: str | None = None,
    now: datetime | None = None,
) -> tuple[ApiKeyInfo, str]:
    """Create a scoped, expiring API key for ``organization_id``. Raw secret is returned ONCE."""
    if not (1 <= expires_in_days <= MAX_EXPIRY_DAYS):
        raise InvalidRequestError(f"expires_in_days must be between 1 and {MAX_EXPIRY_DAYS}")
    clean_scopes = validate_scopes(scopes)
    clean_sources = validate_allowed_sources(allowed_sources)
    clean_ips = validate_ip_allowlist(ip_allowlist)
    moment = now or datetime.now(UTC)

    raw_key = KEY_PREFIX_TAG + secrets.token_urlsafe(32)
    prefix = raw_key[:17]
    scope_session(session, organization_id)
    row = ApiKeyRecord(
        id=str(uuid4()),
        organization_id=organization_id,
        name=name.strip(),
        prefix=prefix,
        key_hash=_hash_key(raw_key),
        scopes=clean_scopes,
        allowed_sources=clean_sources,
        ip_allowlist=clean_ips,
        expires_at=moment + timedelta(days=expires_in_days),
        revoked_at=None,
        last_used_at=None,
        use_count=0,
        created_by=created_by,
        created_at=moment,
    )
    session.add(row)
    session.flush()
    return _info(row), raw_key


def list_api_keys(session: Session, organization_id: str | None = None) -> list[ApiKeyInfo]:
    stmt = select(ApiKeyRecord).order_by(ApiKeyRecord.created_at.desc())
    if organization_id is not None:
        stmt = stmt.where(ApiKeyRecord.organization_id == organization_id)
    return [_info(r) for r in session.scalars(stmt).all()]


def revoke_api_key(
    session: Session,
    key_id: str,
    *,
    organization_id: str | None = None,
    now: datetime | None = None,
) -> ApiKeyInfo:
    stmt = select(ApiKeyRecord).where(ApiKeyRecord.id == key_id)
    if organization_id is not None:
        stmt = stmt.where(ApiKeyRecord.organization_id == organization_id)
    row = session.scalar(stmt)
    if row is None:
        raise NotFoundError("API key not found")
    if row.revoked_at is None:
        row.revoked_at = now or datetime.now(UTC)
        session.flush()
    return _info(row)


def rotate_api_key(
    session: Session,
    key_id: str,
    *,
    organization_id: str | None = None,
    expires_in_days: int | None = None,
    rotated_by: str | None = None,
    now: datetime | None = None,
) -> tuple[ApiKeyInfo, ApiKeyInfo, str]:
    """Revoke ``key_id`` and atomically create a replacement with identical scopes & limits."""
    moment = now or datetime.now(UTC)
    stmt = select(ApiKeyRecord).where(ApiKeyRecord.id == key_id)
    if organization_id is not None:
        stmt = stmt.where(ApiKeyRecord.organization_id == organization_id)
    old = session.scalar(stmt)
    if old is None:
        raise NotFoundError("API key not found")
    remaining = max(1, min(MAX_EXPIRY_DAYS, int((old.expires_at - old.created_at).days or 90)))
    ttl_days = expires_in_days if expires_in_days is not None else remaining
    old.revoked_at = moment
    new_info, raw_key = create_api_key(
        session,
        old.organization_id,
        name=old.name,
        scopes=old.scopes,
        expires_in_days=ttl_days,
        allowed_sources=old.allowed_sources,
        ip_allowlist=old.ip_allowlist,
        created_by=rotated_by,
        now=moment,
    )
    return _info(old), new_info, raw_key


def authenticate_api_key(
    session: Session,
    raw_key: str | None,
    *,
    required_scope: str | None = None,
    client_ip: str | None = None,
    source_id: str | None = None,
    now: datetime | None = None,
) -> ApiKeyContext:
    """Authenticate a scoped API key, enforce expiry, IP allowlists, scope, and source binding."""
    if not raw_key or not raw_key.startswith(KEY_PREFIX_TAG):
        raise UnauthorizedError("Valid API key required")
    digest = _hash_key(raw_key)
    moment = now or datetime.now(UTC)
    scope_session(session, None)
    row = session.scalar(select(ApiKeyRecord).where(ApiKeyRecord.key_hash == digest))
    if row is None or not hmac.compare_digest(row.key_hash, digest):
        raise UnauthorizedError("Invalid API key")
    if row.revoked_at is not None:
        raise UnauthorizedError("API key has been revoked")
    if row.expires_at <= moment:
        raise UnauthorizedError("API key has expired")

    org = session.get(OrganizationRecord, row.organization_id)
    if org is None or not org.active:
        raise UnauthorizedError("Organization is not active")

    # Enforce per-key IP allowlist AND organization IP allowlist (FND-24).
    scope_session(session, row.organization_id)
    if row.ip_allowlist and not ip_is_allowed(client_ip, row.ip_allowlist):
        log.warning("api_key_ip_refused", key_id=row.id, organization_id=row.organization_id)
        raise IpNotAllowedError
    org_policy = PolicyRepository(session).get(row.organization_id)
    if org_policy.ip_allowlist and not ip_is_allowed(client_ip, org_policy.ip_allowlist):
        log.warning("api_key_org_ip_refused", key_id=row.id, organization_id=row.organization_id)
        raise IpNotAllowedError

    scopes = frozenset(row.scopes or ())
    if required_scope is not None and required_scope not in scopes:
        log.warning(
            "api_key_scope_denied",
            key_id=row.id,
            required_scope=required_scope,
            organization_id=row.organization_id,
        )
        raise ForbiddenError

    sources = frozenset(row.allowed_sources or ())
    if source_id is not None and sources and source_id not in sources:
        log.warning(
            "api_key_source_denied",
            key_id=row.id,
            source_id=source_id,
            organization_id=row.organization_id,
        )
        raise ForbiddenError

    row.last_used_at = moment
    row.use_count = int(row.use_count) + 1
    session.flush()
    return ApiKeyContext(
        key_id=row.id,
        organization_id=row.organization_id,
        name=row.name,
        prefix=row.prefix,
        scopes=scopes,
        allowed_sources=sources,
        expires_at=row.expires_at,
    )
