# ADR 0010: Organizations and tenant scoping (FND-15)

Status: accepted, 2026-11-18. D-09 confirmed: a customer is a user of an outside organization served from one deployment.

## Context

One deployment must serve several customers without mixing their data (problem P10). Adding the scope later would touch every table and query, so it is done now.

## Decisions

| Decision | Why |
|---|---|
| A table `organizations` (id, name, unique ignoring case, active). Migration 0013 creates it with a **Default** organization and moves every existing row there. A schema created from the models also gets the default organization. | Nothing is lost, and nothing needs naming while there is one organization. |
| `organization_id` on the root tables: identities, imports, events, dataset purge records. Permissions, roles, credentials and MFA methods follow their identity, so they have no column of their own. The identity key is now (organization, source, external id): the same login can exist in two organizations. | Fewer places to get wrong. |
| Scoping happens in one place, `db/tenancy.py`: a request sets the organization on its database session, and a `do_orm_execute` hook adds the filter to every read, update and delete on those tables (children through an identity subquery). Inserts take the session's organization, or the default. | A repository method cannot forget the filter. |
| A customer is always scoped to their own organization; the `X-Organization` header is ignored. A customer whose organization is missing or inactive gets 403. | The customer cannot choose. |
| Platform staff see every organization unless they name one with `X-Organization` (unknown: 404). A change (import, classify, purge) must name one once there is more than one organization (422); with only the default, nothing needs naming. | Never guess which customer's data to change or wipe. |
| An object in another organization is a 404 with the same body as one that does not exist. | The answer must not confirm that it exists. |
| Organizations: `POST/GET/PATCH /organizations`. Staff list; only an admin creates, renames or deactivates. A customer cannot list them. An organization with data cannot be deleted (no delete endpoint; the foreign key refuses it). | Deactivating is reversible; deleting is a purge. |
| A user has `organization_id`: required for a customer, forbidden for staff. The CLI takes `--organization`. | Matches D-09. |
| A guard test records the SQL of every read route as a customer and as staff naming an organization, and fails if a statement on a tenant table has no organization filter. | Catches a future query that bypasses the hook. |
| Purge deletes only the scoped organization's rows and the purge record carries the organization. | Matches T07. |

## Known limits

- The plan said `POST /imports?organization=B`; the header is used instead so it applies the same way to every route. The plan is updated.
- SQLite has no row-level security; the filter is applied by the application. A raw SQL statement bypassing the ORM would not be filtered (the repositories use none outside the tenant-aware paths; the guard test covers the read routes).
- The bulk-by-primary-key update used by classification is not re-filtered: its rows were found by a filtered query in the same request.
- Per-organization settings (thresholds, retention) do not exist; all organizations share one configuration.
- The per-process import lock (D-S1-02) is still global, not per organization.
