# ADR 0018: Privilege escalation paths and the privilege graph (IDN-10, UI-04)

Status: accepted, 2026-11-24

## Context

An identity that is not an administrator today can still be one in two steps: it is in a group that holds a role that carries a permission that lets the holder write policy. Listing roles one identity at a time does not show that. The answer needs a graph, it must come out the same every time, it must survive the circular group nesting that real directories have, and it must not turn "we have no group data" into "nobody can escalate".

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | The graph has five kinds of node (identity, group, role, permission, administrator access) and five kinds of edge: `member_of`, `has_role`, `has_permission`, `grants`, `escalates`. A path is the fewest steps from an identity to a way into administrator access | Fewest steps is the question an analyst asks first, and it is cheap to answer exactly |
| 2 | It is built from what is already imported (each identity's roles and permissions) plus a new import, `import_type=access_links`: group memberships (an identity or a group in a group), group roles, and the permissions a role carries. One row is one edge, in our own layout only (`kind`, `from_type`, `source`, `from`, `to`). `from_type` can be left out: it follows from the kind | Directory exports have no common shape for nesting. Same row report, strict mode and re-import behaviour as every other file |
| 3 | Administrator access is reached by: an administrator role (the built-in names plus `TRUSTGRID_ADMIN_ROLES`), an all-actions permission, or an escalation permission, one that lets the holder grant themselves more (for example `iam:PutRolePolicy`, `iam:PassRole`, `Application.ReadWrite.All`; wildcards allowed). Escalation permissions lead through an "Administrator access" node of the organization. The list is in `identity/paths.py` and `TRUSTGRID_ESCALATION_PERMISSIONS` adds to it | The permission list is short and public; a site knows its own dangerous permissions best |
| 4 | A role that has expired is not a way in. Permissions an identity holds directly are kept in the graph only if they are escalation or all-actions permissions, since no other can lie on a path | Keeps the graph small without changing any answer |
| 5 | Search is breadth first from the identity (or backwards from the targets for the whole estate, in one pass) and equal-length paths are broken by the smallest node keys, so the same data always gives the same path. The one-identity and whole-estate answers are tested to agree | A path that changes between two page loads cannot be trusted or discussed |
| 6 | Cycles end: a node is visited once. Searches stop at 12 steps (`TRUSTGRID_PATH_MAX_DEPTH`); a path that exists but is longer is reported as `too_long`, not as "no path" | Honest about what was not looked at |
| 7 | Unknown is never safe. The result has five states: `admin` (holds it itself, one step), `path`, `none` (it has roles, permissions or groups and none leads there), `too_long`, and `unknown` (nothing is known about it). The summary says `links_loaded` is false when no group, group-role or role-permission data exists, and the page says only direct roles and permissions could be followed | Without group data most paths cannot be seen; saying so beats a clean-looking zero |
| 8 | Names of groups, roles and permissions are local to an organization: a group called "Ops" in one is not the group "Ops" in another, and each organization has its own administrator node. The `access_links` table (migration 0016) is per organization, an identity member is deleted with the identity, and it is in the tenancy filter and the SQL guard test | Another organization's groups must never open a path in this one |
| 9 | The graph is built on each request and never stored, like the identity checks | A new import shows at once, and there is nothing to go stale |
| 10 | Endpoints (all `identities.read`): `GET /identities/escalation-paths`, `/identities/{id}/escalation-path`, `/identities/escalation-summary`, `GET /privilege-graph`. The graph endpoint sends the union of the shortest paths, shortest first, within `max_nodes` (default 300; the first path is always sent), sorted, and says how many paths were left out | The picture stays readable and the same data draws the same picture |
| 11 | The web page "Privilege paths" has a summary, a layered graph (identities, groups, roles, permissions, administrator access, left to right), a table of the same paths, and the selected path written out in words. Each kind of node has its own shape and a legend names them; the highlighted path is thicker, not only a different colour. A person can be chosen in the table or in the graph, with the mouse or the keyboard. Names are drawn as text, long ones are cut with the full name as a tooltip, at most 400 nodes are drawn and the page says how many there are. The picture downloads as SVG or PNG | A graph alone is not accessible, so everything in it is also a list; and a browser should not freeze on a big estate |
| 12 | The overview has a "Paths to admin" tile. The risk score (ADR 0016) does not use paths yet | Adding a category changes every score; that is a decision for its own feature |
| 13 | The generated demo has department groups, one group in another, a circle of two groups, a role that can write policy (so a whole team can escalate), contractors who reach it through a help-desk group, projects that reach it through the circle, and a build account that holds a policy-attaching permission. The synthetic purge removes the generated links | The demo shows two-step to six-step paths, a circle, and identities with no path |

## Known limits

- Only the shortest path is found. There is no "riskiest" path and no ranking of alternatives.
- There are no deny rules, conditions or resource scopes: a permission is either an escalation permission or it is not. The built-in list is not exhaustive.
- The whole graph is rebuilt on every request. It took 0.04 s for 264 identities and 0.08 to 0.16 s for 714 (the largest demo); at 20,000 identities it is expected to take a few seconds, but that has not been measured. The search itself handles 50,000 nodes in 0.4 s.
- The real-data purge by source removes identities and the links that belong to them, but not group or role links that name no identity; delete them by purging the whole dataset.
- The graph has no zoom, pan or node search; it scrolls. PNG export has no automated test.
