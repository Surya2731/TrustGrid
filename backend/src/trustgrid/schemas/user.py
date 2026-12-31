"""User accounts and login sessions. Password hashes stay inside these models and are never
shown in repr() or returned by the API."""

from datetime import datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import Field

from trustgrid.schemas.common import FrozenModel


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
    AUDITOR = "auditor"  # read-only, with access to the audit log
    ENTERPRISE = "enterprise"  # runs one organization: its users, data and collectors
    CUSTOMER = "customer"  # belongs to one organization and sees only its data, read-only


# Accounts of an outside organization. They have exactly one organization and are always limited to
# it; every other role is platform staff and has none.
ORGANIZATION_ROLES = frozenset({Role.ENTERPRISE, Role.CUSTOMER})


class Portal(StrEnum):
    """Where someone signs in (FND-18). Each account belongs to one."""

    ADMIN = "admin"  # the platform team
    ENTERPRISE = "enterprise"
    CUSTOMER = "customer"


def portal_of(role: Role) -> Portal:
    return Portal(role.value) if role in ORGANIZATION_ROLES else Portal.ADMIN


# The original three roles nest. The newer roles do not fit a ladder: see auth/permissions.py.
_LADDER = {Role.VIEWER: 0, Role.ANALYST: 1, Role.ADMIN: 2}


def has_at_least(role: Role, minimum: Role) -> bool:
    """The legacy ladder viewer < analyst < admin; a higher role can do what a lower one can.
    Roles outside the ladder (auditor, enterprise, customer) are never at least anything here."""
    return role in _LADDER and minimum in _LADDER and _LADDER[role] >= _LADDER[minimum]


class UserAccount(FrozenModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    email: str
    password_hash: str = Field(repr=False)
    role: Role
    organization_id: str | None = None  # set for ORGANIZATION_ROLES; None for staff
    is_active: bool = True
    must_change_password: bool = False
    mfa_enabled: bool = False
    sso_linked: bool = False  # signs in through the identity provider (FND-16)
    failed_attempts: int = 0
    locked_until: datetime | None = None
    last_login_at: datetime | None = None
    created_at: datetime | None = None


class AuthSession(FrozenModel):
    id: str
    user_id: str
    created_at: datetime
    sso: bool = False  # signed in through the identity provider
    revoked_at: datetime | None = None


class StoredRefreshToken(FrozenModel):
    id: str
    session_id: str
    expires_at: datetime
    used_at: datetime | None = None
