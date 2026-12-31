# ADR 0006: Standing administrator roles (IDN-05)

Status: accepted, 2026-11-17

## Context

IDN-05 finds administrator roles that are held permanently and recommends just-in-time (JIT) elevation (the elevation workflow itself is IDN-14). It needs role data with an expiry, which the product did not hold, and the plan leaves open what counts as an administrator role, what counts as "time-bound", and how a break-glass account is recognised.

## Decisions

| Decision | Why |
|---|---|
| A new table `role_grants` (identity, role, scope, granted_at, expires_at, last_used, usage_known), deleted with its identity, imported with `import_type=roles` in our own layout. It shares the importer with permissions (IDN-04): one code path for validation, strict mode, repeat-safety and reporting. | Roles and permissions are different things, but importing them is the same job. |
| No expiry means the role never expires. A file without an `expires_at` column, or a blank cell, gives a permanent role. A later file can add an expiry or clear it. | Most directories (AD groups) have no expiry at all, and "standing" is the accurate word for them. Unlike usage, there is no useful third state. |
| Standing means no expiry, or an expiry further away than `TRUSTGRID_TIMEBOUND_MAX_DAYS` (default 7). Exactly the limit is time-bound; the expiry moment itself counts as expired, and an expired role is not in force. | A year-long "time-bound" role is not JIT. A longer limit suits quarterly access reviews, a shorter one strict JIT. |
| An administrator role is a name with the word admin, admins, administrator, administrators, root or superuser, or exactly "owner", or a name in `TRUSTGRID_ADMIN_ROLES`. Whole words, so "Administrative Assistant" and "Application Owner" are not. | A name list is crude but predictable. The configured list covers roles like "Contributor" at a root scope, which no name rule can see. |
| Severity: high; low if the account is disabled; info if the account is on the break-glass allowlist. One finding per standing role, naming the role (not the account). | A disabled account cannot use the role but could be switched on. The finding is never hidden. |
| Break-glass accounts are listed in `TRUSTGRID_BREAK_GLASS_ACCOUNTS` and matched on the whole login, name or an email address in the source attributes (any case). Informational only. | Emergency accounts are meant to hold a standing role. A partial match would silence the wrong account. |
| Each finding recommends making the role eligible for JIT elevation. If usage is reported and the role was never used, or not used for 90 days (the permission window), the recommendation is to remove it or make it JIT. | The point of the feature is the next step, and an unused standing admin is the clearest case. |
| Judged when asked, never stored. | Same as IDN-03 and IDN-04. |
| Nested groups are not expanded. The roles file lists effective roles; expanding group membership (and spotting group loops) is the source's job or a later import transform. | The importer would need the group graph. A loop-safe expansion belongs with privilege paths (IDN-10), which needs that graph anyway. |

## Known limits

- The list reads every role. About 1.4 s for 20,000 identities and 50,000 roles; about 7.4 s for 100,000 identities and 250,000 roles.
- Role names are matched by words; a custom admin role with an ordinary name must be added to `TRUSTGRID_ADMIN_ROLES`. A comma in a role name cannot be listed there.
- Role and group expansion is not done (see above). No role data comes from the generator yet, so demo data has no standing admins.
- "Time-bound" is judged at the time of the request from `expires_at`; the product does not know whether the role was handed out by a JIT process.
