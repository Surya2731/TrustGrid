# ADR 0022: The trust map (UI-05)

Status: accepted, 2026-12-25

## Context

Findings on integrations (orphaned, dormant, over-scoped) are lists. To see who owns what, and what an integration can reach, an analyst needs a picture, and it must stay readable at several hundred integrations.

## Decisions

| # | Decision | Why |
|---|---|---|
| 1 | `GET /trust/map` returns nodes (owners, integrations, data) and links (`owns`, `reaches` with an access level, `creates`), computed on request from the inventory | Nothing new is stored |
| 2 | An integration with no owner has no owner node and is marked; an owner who left is marked on the owner and on the integration; one owner of many integrations is one node | The gaps are the point of the picture |
| 3 | Data is shown at the highest access any integration has to it; unrecognised scopes add no data node | No false comfort and no invented reach |
| 4 | With too many integrations the riskiest are kept; a link to one left out is not drawn; a risk filter keeps only those at or above a level | The map stays readable and says it is trimmed |
| 5 | Organizations never share nodes; the same input in any order gives the same graph | |

## Known limits

- Past the node limit the riskiest integrations are kept and the rest are left out of the picture (the list views still show them).
