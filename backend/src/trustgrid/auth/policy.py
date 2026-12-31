"""Per-organization access policy validation, IP allowlist matching, and storage (FND-24)."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv6Address, ip_address, ip_network

from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.requests import Request

from trustgrid.core.errors import InvalidRequestError
from trustgrid.db.models import OrganizationPolicyRecord

MAX_ALLOWLIST_ENTRIES = 100


@dataclass(frozen=True)
class OrgAccessPolicy:
    organization_id: str
    ip_allowlist: tuple[str, ...] = ()
    session_max_hours: int | None = None
    access_token_minutes: int | None = None
    require_mfa: bool = False
    updated_by: str | None = None
    updated_at: datetime | None = None

    def as_audit_dict(self) -> dict[str, object]:
        return {
            "ip_allowlist": list(self.ip_allowlist),
            "session_max_hours": self.session_max_hours,
            "access_ttl_minutes": self.access_token_minutes,
            "require_mfa": self.require_mfa,
        }


def validate_ip_allowlist(entries: Sequence[str]) -> list[str]:
    """Validate and canonicalize IP addresses and CIDR ranges. Rejects malformed entries."""
    if len(entries) > MAX_ALLOWLIST_ENTRIES:
        raise InvalidRequestError(f"IP allowlist cannot exceed {MAX_ALLOWLIST_ENTRIES} entries")
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in entries:
        text = raw.strip()
        if not text:
            raise InvalidRequestError("IP allowlist entries cannot be blank")
        try:
            net = ip_network(text, strict=False)
        except ValueError:
            raise InvalidRequestError(f"Invalid IP address or CIDR range: {text}") from None
        canonical = str(net)
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(canonical)
    return normalized


def extract_client_ip(request: Request) -> str | None:
    """Return the direct peer IP address from the ASGI request (never trusts X-Forwarded-For)."""
    if request.client is None or not request.client.host:
        return None
    try:
        addr = ip_address(request.client.host)
    except ValueError:
        return None
    if isinstance(addr, IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def ip_is_allowed(client_ip: str | None, allowlist: Sequence[str]) -> bool:
    """Return True if allowlist is empty or ``client_ip`` falls inside one of its CIDRs.

    Fails closed when ``allowlist`` is non-empty and ``client_ip`` is missing or unparseable.
    """
    if not allowlist:
        return True
    if not client_ip:
        return False
    try:
        addr = ip_address(client_ip)
    except ValueError:
        return False
    if isinstance(addr, IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    for cidr in allowlist:
        try:
            if addr in ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


class PolicyRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def get(self, organization_id: str) -> OrgAccessPolicy:
        row = self._session.scalar(
            select(OrganizationPolicyRecord).where(
                OrganizationPolicyRecord.organization_id == organization_id
            )
        )
        if row is None:
            return OrgAccessPolicy(organization_id=organization_id)
        return OrgAccessPolicy(
            organization_id=row.organization_id,
            ip_allowlist=tuple(row.ip_allowlist or ()),
            session_max_hours=row.session_max_hours,
            access_token_minutes=row.access_token_minutes,
            require_mfa=bool(row.require_mfa),
            updated_by=row.updated_by,
            updated_at=row.updated_at,
        )

    def upsert(
        self,
        organization_id: str,
        *,
        ip_allowlist: Sequence[str],
        session_max_hours: int | None,
        access_token_minutes: int | None,
        require_mfa: bool,
        updated_by: str | None,
        now: datetime | None = None,
    ) -> tuple[OrgAccessPolicy, OrgAccessPolicy]:
        canonical = validate_ip_allowlist(ip_allowlist)
        moment = now or datetime.now(UTC)
        before = self.get(organization_id)
        row = self._session.scalar(
            select(OrganizationPolicyRecord).where(
                OrganizationPolicyRecord.organization_id == organization_id
            )
        )
        if row is None:
            row = OrganizationPolicyRecord(
                organization_id=organization_id,
                ip_allowlist=canonical,
                session_max_hours=session_max_hours,
                access_token_minutes=access_token_minutes,
                require_mfa=require_mfa,
                updated_by=updated_by,
                updated_at=moment,
            )
            self._session.add(row)
        else:
            row.ip_allowlist = canonical
            row.session_max_hours = session_max_hours
            row.access_token_minutes = access_token_minutes
            row.require_mfa = require_mfa
            row.updated_by = updated_by
            row.updated_at = moment
        self._session.flush()
        after = OrgAccessPolicy(
            organization_id=organization_id,
            ip_allowlist=tuple(canonical),
            session_max_hours=session_max_hours,
            access_token_minutes=access_token_minutes,
            require_mfa=require_mfa,
            updated_by=updated_by,
            updated_at=moment,
        )
        return before, after
