# ADR 0005: Granted against used permissions (IDN-04)

Status: accepted, 2026-11-17

## Context

IDN-04 compares what an identity may do with what it does, and flags permissions that are unused or too broad. Until now the product held no permission data at all: the plan's `RoleGrant` entity was not built, and the importer only read identities. So this feature needed a way to store and import permissions as well as the analysis.

## Decisions

| Decision | Why |
|---|---|
| A new table `permission_grants`, one row per permission: identity, permission, scope, granted_at, last_used, `usage_known`. Deleted with its identity (foreign key cascade), so purging a dataset removes its permissions too. | The unit of analysis is the permission. Roles (`RoleGrant`, IDN-05 and IDN-14) stay separate. |
| `usage_known` says whether the source reports use. `last_used` empty with `usage_known` true means never used; with it false means no data. No data is `unknown` and is never counted as unused. | An export with no usage column would otherwise make every permission look unused and every identity excessive. |
| Permissions arrive through the existing import, `import_type=permissions`, in our own layout (`source`, `external_id`, `permission`, optional `scope`, `granted_at`, `last_used`). A row names an identity already imported; a row for an unknown identity is reported (`unknown_identity`), not guessed. A file adds and updates and never removes. Same limits, strict mode, formula defusing and idempotence as identity files. | One import path to secure and test. |
| Only the generic layout for now. Real exports (AWS IAM access advisor, Entra role assignments) need their own transforms. | They are separate pieces of work with their own formats; the transform layer from IDN-01 is where they go. |
| A permission is unused when its use is reported and it was not used for the window (90 days) or more, or never. Exact, and "or more" is flagged, as for IDN-03. A grant that was never used but is younger than the window is `new`. | Same convention as stale accounts, so one rule to remember. |
| Findings: `wildcard_all` (`*`, `*:*`, `*.*`) critical; `wildcard_service` (`iam:*`) high for iam, sts, organizations, kms, secretsmanager, cloudtrail and account, else medium; `unbounded_scope` (`*`, `/`, `all`) medium; `unused` medium if half or more of the grants whose use is known are unused, else low. Each rule once per identity with a count. | Wildcards are over-broad whether or not they are used. Partial wildcards such as `s3:Get*` are not judged: too many are legitimate. |
| Judged when asked, never stored. | Same as IDN-03: it follows the window setting and the clock. |
| The org summary reports the percent of identities that hold grants and have a finding, plus counts by worst severity and by class. The denominator is identities with grants, because identities with no permission data are not "least privilege". | The plan asks for a percent with excessive permissions; this is the honest base. |
| The generator plants grants of known kinds with its own random stream (identities and events of a seed do not change), so T04 compares the summary with ground truth instead of with itself. | A test that computes the answer with the same code proves nothing. |

## Known limits

- The org summary reads every grant. About 3.8 s for 20,000 identities and 170,000 grants (the cost is reading rows, not the rules). A million grants would be about 20 s: it should become a cached or background job before the UI shows it.
- One grant set per identity cannot say which individual permission is dangerous: only wildcards and scope are judged by name. A sensitive-permission catalogue is future work.
- "Unused" depends on the source's usage window: AWS access advisor keeps 400 days, others less. A source that only reports the last 30 days would call most permissions unused at a 90-day window; the user sets the window to match.
- Demo data is dated March 2026, so judged at today's date everything is unused; tests judge at the generator's own time.
- The plan's `RoleGrant` fields (role, expires_at) arrive with IDN-05 and IDN-14.
