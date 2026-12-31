"""FND-14: one permission matrix for every role."""

import pytest

from trustgrid.auth.permissions import (
    CUSTOMER_PERMISSIONS,
    ROLE_PERMISSIONS,
    Permission,
    permissions_of,
)
from trustgrid.schemas.user import Role, has_at_least


def test_fnd_14_t01_one_matrix_covers_every_role() -> None:
    assert (
        set(ROLE_PERMISSIONS)
        == set(Role)
        == {
            Role.ADMIN,
            Role.ANALYST,
            Role.VIEWER,
            Role.AUDITOR,
            Role.ENTERPRISE,
            Role.CUSTOMER,
        }
    )
    assert ROLE_PERMISSIONS[Role.ADMIN] == frozenset(Permission)
    assert ROLE_PERMISSIONS[Role.CUSTOMER] == CUSTOMER_PERMISSIONS == {Permission.IDENTITIES_READ}


def test_fnd_14_the_three_original_roles_still_nest() -> None:
    viewer, analyst, admin = (ROLE_PERMISSIONS[r] for r in (Role.VIEWER, Role.ANALYST, Role.ADMIN))
    assert viewer < analyst < admin


def test_fnd_14_the_auditor_reads_and_audits_but_never_changes_anything() -> None:
    auditor = ROLE_PERMISSIONS[Role.AUDITOR]
    assert Permission.AUDIT_READ in auditor
    assert Permission.IMPORTS_READ in auditor
    for changing in (
        Permission.IMPORTS_WRITE,
        Permission.IDENTITIES_CLASSIFY,
        Permission.DATASETS_PURGE,
        Permission.ORGANIZATIONS_MANAGE,
    ):
        assert changing not in auditor


def test_fnd_14_only_admin_and_auditor_may_read_the_audit_log() -> None:
    holders = {
        role for role, granted in ROLE_PERMISSIONS.items() if Permission.AUDIT_READ in granted
    }
    assert holders == {Role.ADMIN, Role.AUDITOR}


def test_fnd_14_the_customer_has_no_staff_permission() -> None:
    staff_only = set(Permission) - CUSTOMER_PERMISSIONS
    assert staff_only
    assert not (ROLE_PERMISSIONS[Role.CUSTOMER] & staff_only)


def test_fnd_14_an_unknown_role_has_no_permissions() -> None:
    assert permissions_of("superuser") == frozenset()
    assert permissions_of("") == frozenset()
    assert permissions_of(Role.VIEWER) == ROLE_PERMISSIONS[Role.VIEWER]
    assert permissions_of("viewer") == ROLE_PERMISSIONS[Role.VIEWER]


@pytest.mark.parametrize("role", [Role.AUDITOR, Role.ENTERPRISE, Role.CUSTOMER])
def test_fnd_14_the_old_ladder_does_not_stretch_to_new_roles(role: Role) -> None:
    # require_role is the legacy viewer < analyst < admin ladder; new roles fail closed there.
    assert not any(has_at_least(role, minimum) for minimum in Role)
    assert not any(has_at_least(r, role) for r in (Role.VIEWER, Role.ANALYST, Role.ADMIN))
