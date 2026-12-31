# Manual test report: application user management (FND-12), 2026-11-18

Build: `make ci` green (1258 tests, 98.61% coverage, ruff, mypy strict, bandit).
Run on a live uvicorn server with a throwaway database and one admin made on the command line.

## 1. Live check (MT-S1-15g)

| Check | Result | Right? |
|---|---|---|
| Admin creates `Ann@Example.com` as analyst | 201; stored as `ann@example.com`; the answer has id, email, role, organization, active, locked, last sign-in, created time, and no password or hash | yes |
| Same address in another letter case | 409 conflict | yes |
| Password "short" | 422, "Password must be at least 12 characters", the password is not echoed | yes |
| An extra field (`is_admin`) in the body | 422 validation error | yes |
| Ann (analyst) lists users, creates a user | 403, 403 | yes |
| Ann classifies identities | 200 | yes |
| Admin demotes Ann to viewer; Ann repeats the same call with the same token | 403 (no new login needed) | yes |
| Admin disables Ann | her old token gets 401; login gets 401 | yes |
| The only admin demotes themself; disables themself | 409 and 409 ("There must be at least one active administrator") | yes |
| List viewers, page size 2 | total 4, first two by email, no secret field in any row | yes |
| Unknown user id | 404 | yes |
| Server log | no email addresses or passwords; 4 `user_created` and 2 `user_updated` events (the two refused changes are not logged) | yes |

## 2. Other checks

| Check | Result |
|---|---|
| Customers | created with an existing organization; refused without one, with an unknown one, or for staff; moving a user from staff to customer needs an organization and back to staff clears it (tests) |
| Re-enable | clears a lockout (6 wrong passwords, then disable and enable: login works); does not revive the old session (test) |
| Last admin | with two admins one can be demoted, not both; a disabled admin does not count (tests) |
| Every other role (analyst, viewer, auditor, customer) | 403 on all four routes, 401 without a token (tests) |
| FND-14 customer guard | picks up the new routes automatically and still passes |

## 3. Limits

- The last-admin guard is one SQL statement so a simultaneous demotion cannot slip through, but the tests run one step at a time; there is no concurrent test.
- An admin can disable or demote themself when another admin exists, with no confirmation.
- No delete, no password or MFA reset, no invitation: the admin sets the first password and tells the user (FND-13 adds change and reset).
- Not run: the UI (UI-15 is not built) and anything with real data.
