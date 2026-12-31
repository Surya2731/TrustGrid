# ADR 0040: Database-level customer separation with PostgreSQL RLS (FND-20)

Status: accepted, 2026-12-30

## Context

`db/tenancy.py` (`FND-15`) attaches an organization filter to every SQLAlchemy ORM query on tenant tables. For multi-customer production deployments on PostgreSQL, a second wall inside the database itself ensures that even a raw SQL query, a missed ORM filter, or a future bug cannot leak or mutate another organization's rows.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | Enable and `FORCE ROW LEVEL SECURITY` on all 31 tenant tables (27 direct `organization_id` tables + 4 identity-owned tables joined through `identities.organization_id`) | Covers every table guarded by `db/tenancy.py`; `FORCE` ensures even the table owner cannot bypass policies |
| 2 | Policy reads `current_setting('trustgrid.organization_id', true)` and fails closed when unset or empty (`NULLIF(..., '')`) | A connection that forgets to set the tenant context sees zero rows and cannot insert or modify rows |
| 3 | Unscoped platform staff and system tasks explicitly set `'__all__'` inside each transaction via `set_config('trustgrid.organization_id', :org, true)` | Explicit opt-in for cross-tenant reads; `is_local=true` guarantees the setting automatically resets on `COMMIT`/`ROLLBACK` and never leaks across pooled connections |
| 4 | `db/tenancy.py` applies the PostgreSQL GUC automatically on `after_begin` and whenever `scope_session` is called inside an open transaction | Every ORM and raw-SQL session gets the database wall with zero changes to routes or services |
| 5 | Production deployments must connect using a non-superuser role (`NOBYPASSRLS`) | PostgreSQL superusers bypass RLS by design; security tests verify enforcement using a real `NOBYPASSRLS` application role |

## Known limits

- SQLite has no row-level security; on SQLite, tenant separation continues to rely on `db/tenancy.py` and the SQL guard test (`FND-15-T08`).
- Any new tenant table added in a later migration must also enable RLS via `trustgrid.db.rls.apply_rls`.
