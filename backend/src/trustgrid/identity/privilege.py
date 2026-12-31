"""Who counts as privileged, for the checks that treat privileged identities more strictly.

Evidence, in this order (the first that applies is reported):
  1. the source marks it (adminCount, a privileged flag), a built-in administrator group, an
     administrator role named in its attributes, or an admin-like login (IDN-03's rules);
  2. a role in force whose name is an administrator role (IDN-05): no expiry, or not yet expired;
  3. an all-actions permission ("*", "*:*") (IDN-04).
Only the kind of evidence is returned, never a name. Used by credential age (IDN-06).
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.repositories import GrantRepository, RoleRepository
from trustgrid.identity.hygiene import Named, privilege_basis
from trustgrid.identity.permissions import is_all_actions
from trustgrid.identity.standing_admin import is_admin_role


@dataclass
class AccountView:
    """The few fields of an identity that privilege rules read."""

    source: str
    external_id: str
    name: str
    raw_attributes: dict[str, Any]


def privileged_basis(account: Named, *, admin_role_in_force: bool, all_actions: bool) -> str | None:
    return (
        privilege_basis(account)
        or ("holds an administrator role" if admin_role_in_force else None)
        or ("holds an all-actions permission" if all_actions else None)
    )


def privileged_bases(
    session: Session, settings: Settings, accounts: Mapping[str, Named], now: datetime
) -> dict[str, str | None]:
    """The privilege evidence of each identity (by id), or None where there is none."""
    ids = set(accounts)
    return bases_from(
        settings,
        accounts,
        now,
        roles=RoleRepository(session).role_expiries(ids),
        permissions=GrantRepository(session).wildcard_permissions(ids),
    )


def bases_from(
    settings: Settings,
    accounts: Mapping[str, Named],
    now: datetime,
    *,
    roles: Iterable[tuple[str, str, datetime | None]],
    permissions: Iterable[tuple[str, str]],
) -> dict[str, str | None]:
    """The same from (identity id, role, expiry) and (identity id, permission) already read."""
    extra = frozenset(settings.admin_roles)
    in_force = {
        identity_id
        for identity_id, role, expires_at in roles
        if is_admin_role(role, extra) and (expires_at is None or expires_at > now)
    }
    everything = {
        identity_id for identity_id, permission in permissions if is_all_actions(permission)
    }
    return {
        identity_id: privileged_basis(
            account,
            admin_role_in_force=identity_id in in_force,
            all_actions=identity_id in everything,
        )
        for identity_id, account in accounts.items()
    }
