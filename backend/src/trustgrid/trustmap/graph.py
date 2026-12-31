"""The trust map as a graph (UI-05): owners, integrations and the data they reach.

Three kinds of node and three kinds of link:

  owner        who an integration names (the same person once); marked when the roster says they
               left. An integration with no owner has no owner node: it is marked on the
               integration, because an empty spot is the finding.
  integration  one per enabled integration, with its scope risk and its ownership state.
  data         a category (mail, files, ...) reached by at least one scope we recognise.

  owns       owner -> integration
  reaches    integration -> data, at the highest access any of its scopes gives
  creates    integration -> integration (what it can create, when both are shown)

A scope we do not recognise reaches nothing and is not drawn; the integration keeps risk
`unknown`. Nodes of different organizations never share a key. When there are more integrations
than asked for, the riskiest are kept, worst findings first, and the result says so. Everything is
sorted, so the same data always gives the same graph. Pure code: no database, no clock.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from trustgrid.trustmap.findings import SEVERITY_ORDER, Ownership
from trustgrid.trustmap.scopes import RISK_ORDER, NormalizedScope, RiskLevel, highest_risk

_RANK = {"read": 0, "write": 1, "admin": 2}
_ACCESS = ("read", "write", "admin")
DEFAULT_MAX = 60


@dataclass(frozen=True)
class MapItem:
    id: str
    organization_id: str
    source: str
    external_id: str
    vendor: str
    name: str
    owner: str | None
    ownership: Ownership
    worst_severity: Literal["critical", "high", "medium"] | None
    scopes: Sequence[NormalizedScope]
    can_create: Sequence[str] = ()


@dataclass(frozen=True)
class MapNode:
    key: str
    type: Literal["owner", "integration", "data"]
    label: str
    organization_id: str
    risk: RiskLevel | None = None  # integrations
    ownership: Ownership | None = None  # owners and integrations
    severity: Literal["critical", "high", "medium"] | None = None  # integrations
    integration_id: str | None = None


@dataclass(frozen=True)
class MapEdge:
    source: str
    target: str
    kind: Literal["owns", "reaches", "creates"]
    access: Literal["read", "write", "admin"] | None = None


@dataclass(frozen=True)
class TrustMap:
    nodes: list[MapNode]
    edges: list[MapEdge]
    truncated: bool
    total_integrations: int
    shown_integrations: int


def build_trust_map(
    items: Sequence[MapItem],
    *,
    max_integrations: int = DEFAULT_MAX,
    vendor: str | None = None,
    min_risk: RiskLevel | None = None,
    category: str | None = None,
) -> TrustMap:
    """The graph of these integrations, filtered, riskiest kept if there are too many."""
    wanted = vendor.strip().casefold() if vendor else None
    chosen: list[MapItem] = []
    for it in items:
        risk = highest_risk(it.scopes)
        if wanted is not None and it.vendor.casefold() != wanted:
            continue
        if min_risk is not None and RISK_ORDER.index(risk) < RISK_ORDER.index(min_risk):
            continue
        if category is not None and not any(
            s.access is not None and s.category == category for s in it.scopes
        ):
            continue
        chosen.append(it)
    chosen.sort(
        key=lambda i: (
            -RISK_ORDER.index(highest_risk(i.scopes)),
            SEVERITY_ORDER[i.worst_severity] if i.worst_severity else 9,
            i.name.casefold(),
            i.id,
        )
    )
    shown = chosen[:max_integrations]

    nodes: dict[str, MapNode] = {}
    edges: dict[tuple[str, str, str], MapEdge] = {}
    key_of = {(i.organization_id, i.source, i.external_id): f"i:{i.id}" for i in shown}
    for it in shown:
        node = f"i:{it.id}"
        nodes[node] = MapNode(
            node,
            "integration",
            it.name,
            it.organization_id,
            risk=highest_risk(it.scopes),
            ownership=it.ownership,
            severity=it.worst_severity,
            integration_id=it.id,
        )
        if it.owner and it.owner.strip():
            who = it.owner.strip()
            owner_key = f"o:{it.organization_id}:{who.casefold()}"
            existing = nodes.get(owner_key)
            if existing is None or (
                it.ownership == "departed" and existing.ownership != "departed"
            ):
                nodes[owner_key] = MapNode(
                    owner_key,
                    "owner",
                    who if existing is None else existing.label,
                    it.organization_id,
                    ownership="departed" if it.ownership == "departed" else "ok",
                )
            edges[(owner_key, node, "owns")] = MapEdge(owner_key, node, "owns")
        best: dict[str, int] = {}
        for scope in it.scopes:
            if scope.access is not None:
                best[scope.category] = max(best.get(scope.category, -1), _RANK[scope.access])
        for cat, rank in best.items():
            data_key = f"d:{it.organization_id}:{cat}"
            nodes.setdefault(data_key, MapNode(data_key, "data", cat, it.organization_id))
            edges[(node, data_key, "reaches")] = MapEdge(node, data_key, "reaches", _ACCESS[rank])  # type: ignore[arg-type]
        for ref in it.can_create:
            source, _, external = ref.partition(":")
            target = key_of.get((it.organization_id, source, external)) or key_of.get(
                (it.organization_id, it.source, ref)
            )
            if target is not None and target != node:
                edges[(node, target, "creates")] = MapEdge(node, target, "creates")
    order = {"owner": 0, "integration": 1, "data": 2}
    return TrustMap(
        sorted(nodes.values(), key=lambda n: (order[n.type], n.label.casefold(), n.key)),
        sorted(edges.values(), key=lambda e: (e.kind, e.source, e.target)),
        truncated=len(chosen) > len(shown),
        total_integrations=len(chosen),
        shown_integrations=len(shown),
    )
