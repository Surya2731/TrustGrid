# Test report: IDN-10 privilege escalation paths and UI-04 privilege graph (2026-11-24)

Build: ruff, ruff format, mypy strict, 1550 backend tests, 98.32% coverage (gate 85%), bandit clean. Frontend: eslint, prettier and tsc clean, 79 component tests, 85.94% statement coverage (gate 80%), 20 browser tests, all passing.

Two things failed on the way and were fixed, not worked around:

- The 50,000-node timing test (IDN-10-T05) failed in the first full run: 3.4 s for every identity at once, over the 2 s limit (1.5 s without coverage tracing, too close). The work for everyone in the same group is now done once per node: 0.37 s (0.85 s with tracing). The test was not loosened.
- The browser test that checks every page at phone width (UI-13-T02) found the new page 807 px too wide, because the graph's grid column grew to the width of the picture. It now scrolls inside its own box. My own browser test also looked for a six-step path on the first page of a list sorted shortest first; it now goes to the last page.

Not done: no one has drawn a small graph by hand and compared (MT-S2-04 by hand); no screen reader was tried (MT-S2-11); 50, 500 and 5,000 nodes were not tried by hand in a browser (MT-S2-09); a graph of 100,000 nodes was not tried (MT-S2-12).

## 1. Live check (demo estate, a running server, throwaway database)

| Check | Result |
|---|---|
| Medium demo (264 identities in three organizations) | 57 can reach administrator access, 36 already have it, 147 have roles or groups and no way up, 24 are unknown. Shortest path 2 steps, longest 6 |
| Planted cases | `ci-deployer` (a build account with a policy-attaching permission): 2 steps. Contractors: through a help-desk group and its role. Project members: `Project A → Project B → Platform Ops → Infrastructure Operator → iam:PutRolePolicy → Administrator access`, 6 steps, through a circle of two groups |
| Answer time | summary 0.04 s, list 0.04 s, graph 0.04 s (90 nodes, 87 edges, nothing left out) |
| Large demo (714 identities) | 146 can reach it; summary 0.08 s, list 0.08 s, graph 0.16 s (179 nodes) |
| Browser, against a real backend | The overview tile opens the page; the graph shows administrator access; choosing `ci-deployer` writes "iam:AttachRolePolicy lets the holder reach Administrator access" and highlights two edges; the longest paths are on the last page |

## 2. Automated checks

| Area | Result |
|---|---|
| IDN-10-T01 direct path of length 1 (also an all-actions permission; an expired role does not count) | Pass |
| IDN-10-T02 shortest multi-hop path with its edges and node kinds; the list and the single report agree | Pass |
| IDN-10-T03 isolated or unknown identity has no path; an identity with no data is `unknown`, not `none` | Pass |
| IDN-10-T04 circular nesting, including a group in itself, terminates | Pass |
| IDN-10-T05 50,000+ nodes: one search and every identity at once, each under 2 s (0.37 s) | Pass |
| Depth cap: a 16-step chain with the cap at 12 reports `too_long`; raised to 20 it is found | Pass |
| Ties: the same path every time; bulk equals single for five random graphs; names match without regard to case or blanks | Pass |
| Import: a row of each kind, `from_type` defaulted from the kind, a kind that does not fit refused, unknown kind refused without echoing it, an identity needs its source, formulas defused, control characters refused, re-import changes nothing, an unknown identity and a duplicate in the file are reported and the rest kept, own layout only, viewer cannot import | Pass |
| Tenancy: two organizations with a group of the same name do not share it; a customer sees only their own; the SQL guard covers the new table | Pass |
| Roles: viewer, analyst, auditor, admin can read; signed out 401 | Pass |
| Graph endpoint: nodes and edges of the paths only, every edge between sent nodes, the way out marked, one identity alone, limited by `max_nodes` with `truncated`, identical on every call | Pass |
| Demo: paths of every length, the circle, a build account, identities with no path; the synthetic purge removes the links; migration 0016 creates the table | Pass |
| UI-04-T01 nodes and edges drawn | Pass (component and browser) |
| UI-04-T02 selecting a person highlights the path and lists it in words; also from the graph; also with the keyboard | Pass |
| UI-04-T03 5,000 nodes: 400 drawn with a notice, no edge to a node that is not drawn | Pass |
| Safety and access: a name with HTML is text, a 200-character name is cut with the full name as a tooltip, the same data draws the same picture in any input order, a legend names every kind of node, axe finds no violations, SVG download is standalone with no script | Pass |
| No group data imported: the page says so and links to the import | Pass |

## 3. Findings and decisions to confirm

| # | Finding | Decision |
|---|---|---|
| P1 | Only the shortest path is found, with no riskiest-path ranking and no deny rules (the manual plan asked for both) | Say if you want a weighted search next |
| P2 | What counts as an escalation permission is a built-in list plus `TRUSTGRID_ESCALATION_PERMISSIONS` | Tell me which permissions your customers care about |
| P3 | Group and role links need a new file (`access_links`); directory exports are not read | Say if you want an Active Directory or Entra group export read directly |
| P4 | The risk score does not use paths yet | Wiring it in changes every score; I would do it as its own feature |
| P5 | The graph is rebuilt on each request: fast on the demo, not measured at 20,000 identities | I can measure it with a generated estate and cache if it matters |
| P6 | The graph scrolls; it has no zoom, pan or node search | The table is the search for now |
| P7 | The real-data purge by source leaves group and role links that name no identity | Purging the whole dataset removes them |
