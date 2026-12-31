"""PostgreSQL Row-Level Security policies for multi-tenant isolation (FND-20).

This is a second wall below SQLAlchemy's session-level tenancy filter (`db/tenancy.py`).
Every query runs inside a transaction whose `trustgrid.organization_id` setting is set with
`set_config(..., is_local=true)`:
  * a customer or enterprise user's organization id -> sees and writes only that organization;
  * `'__all__'` (unscoped platform staff / system jobs) -> sees all organizations;
  * unset or empty -> fails closed (0 rows visible, writes refused).

Note: PostgreSQL superusers bypass RLS even with FORCE ROW LEVEL SECURITY. Production deployments
must connect as a non-superuser role with NOBYPASSRLS.
"""

import re
from collections.abc import Sequence

from sqlalchemy import text
from sqlalchemy.engine import Connection

RLS_SETTING = "trustgrid.organization_id"
ALL_ORGANIZATIONS = "__all__"
POLICY_NAME = "trustgrid_tenant_isolation"
_IDENT = re.compile(r"^[a-z_][a-z0-9_]*$")


def _safe_ident(table_name: str) -> str:
    if not _IDENT.fullmatch(table_name):
        raise ValueError(f"Invalid SQL identifier: {table_name!r}")
    return table_name


def enable_direct_rls_sql(table_name: str) -> tuple[str, ...]:
    table_name = _safe_ident(table_name)
    expr = (
        f"current_setting('{RLS_SETTING}', true) = '{ALL_ORGANIZATIONS}' "
        f"OR organization_id = NULLIF(current_setting('{RLS_SETTING}', true), '')"
    )
    return (
        f'ALTER TABLE "{table_name}" ENABLE ROW LEVEL SECURITY',
        f'ALTER TABLE "{table_name}" FORCE ROW LEVEL SECURITY',
        f'DROP POLICY IF EXISTS {POLICY_NAME} ON "{table_name}"',
        f'CREATE POLICY {POLICY_NAME} ON "{table_name}" USING ({expr}) WITH CHECK ({expr})',
    )


def enable_identity_rls_sql(table_name: str) -> tuple[str, ...]:
    table_name = _safe_ident(table_name)
    # table_name is strictly validated by _safe_ident against ^[a-z_][a-z0-9_]*$ above.
    expr = (
        f"current_setting('{RLS_SETTING}', true) = '{ALL_ORGANIZATIONS}' "  # noqa: S608  # nosec B608
        "OR EXISTS ("
        "SELECT 1 FROM identities "
        f'WHERE identities.id = "{table_name}".identity_id '
        f"AND identities.organization_id = NULLIF(current_setting('{RLS_SETTING}', true), '')"
        ")"
    )
    return (
        f'ALTER TABLE "{table_name}" ENABLE ROW LEVEL SECURITY',
        f'ALTER TABLE "{table_name}" FORCE ROW LEVEL SECURITY',
        f'DROP POLICY IF EXISTS {POLICY_NAME} ON "{table_name}"',
        f'CREATE POLICY {POLICY_NAME} ON "{table_name}" USING ({expr}) WITH CHECK ({expr})',
    )


def disable_rls_sql(table_name: str) -> tuple[str, ...]:
    return (
        f'DROP POLICY IF EXISTS {POLICY_NAME} ON "{table_name}"',
        f'ALTER TABLE "{table_name}" NO FORCE ROW LEVEL SECURITY',
        f'ALTER TABLE "{table_name}" DISABLE ROW LEVEL SECURITY',
    )


def apply_rls(
    connection: Connection,
    direct_tables: Sequence[str],
    identity_tables: Sequence[str],
) -> None:
    if connection.dialect.name != "postgresql":
        return
    for name in direct_tables:
        for stmt in enable_direct_rls_sql(name):
            connection.execute(text(stmt))
    for name in identity_tables:
        for stmt in enable_identity_rls_sql(name):
            connection.execute(text(stmt))


def remove_rls(
    connection: Connection,
    direct_tables: Sequence[str],
    identity_tables: Sequence[str],
) -> None:
    if connection.dialect.name != "postgresql":
        return
    for name in (*direct_tables, *identity_tables):
        for stmt in disable_rls_sql(name):
            connection.execute(text(stmt))
