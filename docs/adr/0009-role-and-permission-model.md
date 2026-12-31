# ADR 0009: Role and permission model (FND-14)

Status: accepted, 2026-11-18

## Context

The product had three roles on a ladder (viewer < analyst < admin). The plan now needs an auditor (read-only, with the audit log) and a customer (an outside organization's user). Neither fits a ladder.

## Decisions

| Decision | Why |
|---|---|
| One matrix, `auth/permissions.py`: a `Permission` per kind of action (identities.read, identities.classify, datasets.read, datasets.purge, imports.read, imports.write, audit.read, organizations.read, organizations.manage) and the set each role holds. Admin holds all. | One place to read and review who can do what. |
| Roles: admin, analyst, viewer, auditor, customer. Analyst and viewer hold what they held before. Auditor: reads identities, datasets and imports, plus the audit log; changes nothing. Customer: reads identities (its own organization's, see ADR 0010) and nothing else. | Matches D-08. |
| Routes declare a permission with `require_permission(...)`; a route any signed-in user may call (their own profile, logout) uses `require_authenticated()`. The legacy `require_role` ladder stays for the original three roles only; roles outside the ladder are never "at least" anything. | The existing FND-05 tests pass unchanged. |
| The app refuses to start if a route that is not public declares no access rule (`assert_all_routes_have_access_rule`), and names the route. It is separate from the older login-only check. | A route added without thinking about access cannot reach production. |
| An unknown role (a row written by hand, or by a newer version) fails closed: the user is treated as missing (401) and the event is logged with the user id only. | Never guess a role. |
| A customer is denied everywhere except routes that grant a customer permission; a guard test calls every route as a customer. | Deny by default. |

## Known limits

- `GET /audit-log` does not exist yet (FND-06); the auditor holds `audit.read` for when it does.
- The matrix is in code, not editable at run time, on purpose.
- Only `identities.read` is customer-safe. New read routes must choose their permission explicitly.
