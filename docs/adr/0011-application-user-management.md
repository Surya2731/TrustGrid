# ADR 0011: Application user management (FND-12)

Status: accepted, 2026-11-18

## Context

Until now application users could only be created on the command line, and nothing could change a role or switch a user off. Admins need to do this through the API.

## Decisions

| Decision | Why |
|---|---|
| Four routes, all admin-only (`users.read`, `users.manage` in the permission matrix): `POST /users`, `GET /users` (filters role, active, organization_id, search; paged, ordered by email), `GET /users/{id}`, `PATCH /users/{id}`. `/users/me` stays open to any signed-in user. | Matches the plan and ADR 0009. |
| A user is shown with id, email, role, organization, active, locked, last sign-in and created time. Never a password, hash or token. The request bodies reject unknown fields. | No secret can leave by accident; no field can be set by guessing a name. |
| Emails are stored in lower case; a duplicate in any letter case is a 409. A weak or over-long password, a bad address or a broken organization rule is a 422. The password is never echoed back. | Same rules as the command line. |
| `PATCH` changes role, active state and, for a customer, the organization. After the change the user must still satisfy the rule: a customer has an existing organization, staff have none (moving to staff clears it). Email and password are not changed here. | Keeps the FND-15 rule true at all times. Passwords belong to FND-13. |
| A role change needs no extra step: every request reads the role from the database, so tokens already issued see it at once. | Already how FND-05 works. |
| Disabling ends all the user's sessions at once; re-enabling does not bring them back and clears any lockout. | A disabled user must not keep a live session; a re-enabled user starts clean. |
| The last active administrator cannot be demoted, switched to customer or disabled (409). The check and the change are one `UPDATE`, so two admins acting on each other at the same moment cannot both succeed. A disabled admin does not count as one. | The product must never lock everyone out of administration. |
| Logs carry the user id, the acting admin's id and the role and state, never the email or password. | Same privacy rule as login. |

## Known limits

- An admin can disable or demote themself when another active admin exists. There is no "are you sure".
- No delete: a user is disabled, not removed, so their history stays attributable. Deleting waits for the audit log (FND-06).
- No password reset or MFA reset here (FND-13), and no invitation email: the admin sets the first password and shares it themself.
- The last-admin rule is tested one step at a time; the single-statement guard is what protects the simultaneous case, and it has no concurrent test.
- Customers are listed with staff; there is no per-organization user view.
