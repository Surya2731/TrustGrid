# Manual test report: roles, organizations and the customer role (FND-14, FND-15), 2026-11-18

Build: `make ci` green (1238 tests, 98.68% coverage, ruff, mypy strict, bandit).
Run on a live uvicorn server with a throwaway database, migrated from empty. Users were created with the command line; the customers with `--organization`.

## 1. Live check (MT-S1-15d, MT-S1-15e)

| Check | Result | Right? |
|---|---|---|
| Customer created with no organization (CLI) | refused: "A customer needs an existing organization" | yes |
| Admin creates Acme and Bravo; list shows them with Default | 3 organizations, 0 identities each | yes |
| A second organization named "ACME corp" | 409 | yes |
| Analyst creates an organization | 403 | yes |
| Import with two organizations and no `X-Organization` | refused (422), the message names the header | yes |
| Two identities into Acme, the same two plus one into Bravo | created 2, created 3: the same login exists in both | yes |
| Roles file into Acme (alice is an administrator) | 1 created | yes |
| Staff, no header | 5 identities | yes |
| Staff naming Bravo | 3 identities | yes |
| Customer of Acme | 2 identities (alice, bob) | yes |
| Customer of Acme sending Bravo's id in the header | still 2: the header is ignored | yes |
| Customer of Bravo | 3 identities | yes |
| Customer of Acme fetching Bravo's carol, and fetching an id that does not exist | both 404 with the same code and message | yes |
| Standing administrators | Acme's customer 1, Bravo's customer 0 | yes |
| Customer: import, dataset list, organization list | 403, 403, 403 | yes |
| Viewer: organization list, import | 200, 403 | yes |
| Auditor: identities, import | 200, 403 | yes |
| Purge `aws` with two organizations and no header | refused (422) | yes |
| Purge `aws` naming Acme | 2 identities deleted; Acme empty, Bravo's 3 untouched | yes |
| Deactivate Bravo, then Bravo's customer reads | 403 | yes |
| Server log | no email addresses or passwords; `organization_created` logged twice | yes |

One line of the script (the customer's own `/users/me`) failed because of quoting in the script, not the product; the same result is covered by `test_fnd_15_the_current_user_shows_their_organization`.

## 2. Other checks

| Check | Result |
|---|---|
| Migration 0013 on a database with data | existing identities and imports land in Default; the same login can then exist in two organizations but not twice in one; rollback restores the old schema and keeps the data (tests) |
| SQL guard | every read route, called as a customer and as staff naming an organization, produces SQL that filters tenant tables by organization |
| Route guard | the app refuses to start if a route has no permission rule (test) |
| The original role tests (FND-05) | pass unchanged |

## 3. Scale

The organization filter adds no visible cost. Identity count, first page and text search at 100,000 identities (50,000 per organization): unscoped 4 ms, 41 ms, 181 ms; scoped 7 ms, 34 ms, 128 ms. Reading every identity: 6.2 s unscoped, 2.9 s scoped (half the rows).

## 4. Found during the run

- A timing-dependent IDN-06 test built its date-stamped file twice, so it failed when a second ticked over between the two builds. Fixed by building it once.

## 5. Limits

- `GET /audit-log` does not exist yet (FND-06). The auditor holds `audit.read`, so FND-14-T03 is checked on the existing read and write routes.
- Application user management, password change, MFA for application users and the screens are still to build (FND-12, FND-13, UI-15, UI-16). Today users and customers are created on the command line.
- Isolation is enforced by the application; SQLite has no row-level security. The guard test covers read routes only.
- Not run: a migration on a copy of your real database (MT-S1-15f), and any UI check.
