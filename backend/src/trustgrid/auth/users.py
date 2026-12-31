"""Creating user accounts. Used by the command line and the auth service."""

import re

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import record
from trustgrid.auth.passwords import hash_password, validate_password_strength
from trustgrid.core.config import Settings
from trustgrid.db.auth_repository import UserRepository
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role, UserAccount

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+$")
MAX_EMAIL_LENGTH = 254
ROLE_NAMES = {Role.ENTERPRISE: "An enterprise administrator", Role.CUSTOMER: "A customer"}
ONLY_THESE_BELONG = "Only an enterprise administrator or a customer belongs to an organization"


def normalize_email(email: str) -> str:
    cleaned = email.strip().lower()
    if len(cleaned) > MAX_EMAIL_LENGTH or not _EMAIL.match(cleaned):
        raise ValueError("Not a valid email address")
    return cleaned


def may_use_password(user: UserAccount, settings: Settings) -> bool:
    """May this account sign in without the identity provider (FND-16)?"""
    if not settings.sso_enabled:
        return True
    listed = user.email in settings.sso_local_admins
    if settings.sso_enforced:
        return listed and user.role is Role.ADMIN
    # With nobody listed for emergencies, the administrators keep their passwords. Otherwise
    # nobody could get in and repair things when the provider fails.
    nobody_listed = not settings.sso_local_admins
    return listed or not user.sso_linked or (nobody_listed and user.role is Role.ADMIN)


def create_user(
    session: Session,
    email: str,
    password: str,
    role: Role,
    organization_id: str | None = None,
    must_change_password: bool = False,
) -> UserAccount:
    """Validate and store a new user, and record it in the audit log. The caller commits.

    An enterprise or customer account belongs to exactly one existing organization; platform
    staff belong to none."""
    normalized = normalize_email(email)
    validate_password_strength(password)
    if role in ORGANIZATION_ROLES:
        if organization_id is None or OrganizationRepository(session).get(organization_id) is None:
            raise ValueError(f"{ROLE_NAMES[role]} needs an existing organization")
    elif organization_id is not None:
        raise ValueError(ONLY_THESE_BELONG)
    user = UserAccount(
        email=normalized,
        password_hash=hash_password(password),
        role=role,
        organization_id=organization_id,
    )
    users = UserRepository(session)
    created = users.add(user)
    if must_change_password:
        users.change_password(created.id, created.password_hash, must_change=True)
        created = users.get(created.id) or created
    record(
        session,
        "user.created",
        target_type="user",
        target_id=created.id,
        after={
            "email": created.email,
            "role": created.role,
            "organization_id": created.organization_id,
            "must_change_password": created.must_change_password,
        },
        organization_id=created.organization_id,
    )
    return created
