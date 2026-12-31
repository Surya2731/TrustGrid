"""The permission matrix: what each application role may do (FND-14).

Routes ask for a permission, never for a role, so adding a role means editing this one table.
Staff roles (admin, analyst, viewer, auditor) work across organizations. An enterprise
administrator runs one organization. A customer belongs to one organization and holds only the
permissions in CUSTOMER_PERMISSIONS, which are the ones that are safe to show to an outside reader.
Anything not listed is denied, and a role that is not in the table has no permissions at all (fail
closed).
"""

from enum import StrEnum

from trustgrid.schemas.user import Role


class Permission(StrEnum):
    IDENTITIES_READ = "identities.read"
    IDENTITIES_CLASSIFY = "identities.classify"
    DATASETS_READ = "datasets.read"
    DATASETS_PURGE = "datasets.purge"
    IMPORTS_READ = "imports.read"
    IMPORTS_WRITE = "imports.write"
    EVENTS_READ = "events.read"
    EVENTS_WRITE = "events.write"
    COLLECTORS_READ = "collectors.read"
    COLLECTORS_MANAGE = "collectors.manage"
    RULES_READ = "rules.read"
    RULES_MANAGE = "rules.manage"
    TIMELINE_READ = "timeline.read"
    INCIDENTS_READ = "incidents.read"  # alerts too
    INCIDENTS_MANAGE = "incidents.manage"
    SUPPLY_READ = "supply.read"  # remote tools and infrastructure too
    LISTS_MANAGE = "lists.manage"  # what the rules compare against
    PEOPLE_READ = "people.read"  # candidates and contractors: personal data
    PEOPLE_REVIEW = "people.review"
    RESPONSE_READ = "response.read"  # playbooks, runs, elevations and verifications
    RESPONSE_RUN = "response.run"  # ask for one
    RESPONSE_APPROVE = "response.approve"  # let it act
    LIVE_MANAGE = "live.manage"  # connect real systems that approved actions may reach
    REPORTS_EXPORT = "reports.export"  # take data out as a file: only what they may see
    DEMO_RUN = "demo.run"
    SETTINGS_MANAGE = "settings.manage"  # thresholds and lists, for every organization
    COVERAGE_READ = "coverage.read"  # how far the product itself is built: staff only
    AUDIT_READ = "audit.read"  # the audit log arrives with FND-06
    ORGANIZATIONS_READ = "organizations.read"
    ORGANIZATIONS_MANAGE = "organizations.manage"
    USERS_READ = "users.read"
    USERS_MANAGE = "users.manage"


_P = Permission
ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ADMIN: frozenset(Permission),
    Role.ANALYST: frozenset(
        {
            _P.COVERAGE_READ,
            _P.IDENTITIES_READ,
            _P.IDENTITIES_CLASSIFY,
            _P.DATASETS_READ,
            _P.IMPORTS_READ,
            _P.IMPORTS_WRITE,
            _P.EVENTS_READ,
            _P.EVENTS_WRITE,
            _P.COLLECTORS_READ,
            _P.RULES_READ,
            _P.TIMELINE_READ,
            _P.INCIDENTS_READ,
            _P.RESPONSE_READ,
            _P.SUPPLY_READ,
            _P.INCIDENTS_MANAGE,
            _P.RESPONSE_RUN,
            _P.LISTS_MANAGE,
            _P.PEOPLE_READ,
            _P.PEOPLE_REVIEW,
            _P.REPORTS_EXPORT,
            _P.DEMO_RUN,
            _P.ORGANIZATIONS_READ,
        }
    ),
    Role.VIEWER: frozenset(
        {
            _P.COVERAGE_READ,
            _P.IDENTITIES_READ,
            _P.DATASETS_READ,
            _P.COLLECTORS_READ,
            _P.RULES_READ,
            _P.TIMELINE_READ,
            _P.INCIDENTS_READ,
            _P.RESPONSE_READ,
            _P.SUPPLY_READ,
            _P.ORGANIZATIONS_READ,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            _P.COVERAGE_READ,
            _P.IDENTITIES_READ,
            _P.DATASETS_READ,
            _P.IMPORTS_READ,
            _P.EVENTS_READ,
            _P.COLLECTORS_READ,
            _P.RULES_READ,
            _P.TIMELINE_READ,
            _P.INCIDENTS_READ,
            _P.RESPONSE_READ,
            _P.SUPPLY_READ,
            _P.AUDIT_READ,
            _P.REPORTS_EXPORT,
            _P.PEOPLE_READ,
            _P.ORGANIZATIONS_READ,
        }
    ),
    # Everything below is for their own organization only (api/deps.py scopes the request, and
    # auth/user_admin.py limits which users they can touch). Rules, organizations and purges
    # belong to the platform.
    Role.ENTERPRISE: frozenset(
        {
            _P.IDENTITIES_READ,
            _P.IDENTITIES_CLASSIFY,
            _P.DATASETS_READ,
            _P.IMPORTS_READ,
            _P.IMPORTS_WRITE,
            _P.EVENTS_READ,
            _P.EVENTS_WRITE,
            _P.COLLECTORS_READ,
            _P.RULES_READ,
            _P.TIMELINE_READ,
            _P.INCIDENTS_READ,
            _P.RESPONSE_READ,
            _P.SUPPLY_READ,
            _P.INCIDENTS_MANAGE,
            _P.RESPONSE_RUN,
            _P.LISTS_MANAGE,
            _P.PEOPLE_READ,
            _P.PEOPLE_REVIEW,
            _P.REPORTS_EXPORT,
            _P.USERS_READ,
            _P.USERS_MANAGE,
            _P.COLLECTORS_MANAGE,
            _P.RESPONSE_APPROVE,
        }
    ),
    Role.CUSTOMER: frozenset({_P.IDENTITIES_READ}),
}
CUSTOMER_PERMISSIONS: frozenset[Permission] = ROLE_PERMISSIONS[Role.CUSTOMER]


def permissions_of(role: Role | str) -> frozenset[Permission]:
    """The permissions of a role. A role that is not in the table has none."""
    try:
        return ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return frozenset()
