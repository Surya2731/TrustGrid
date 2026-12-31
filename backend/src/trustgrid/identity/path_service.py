"""Build the privilege graph of the organizations in scope and ask it questions (IDN-10).

An identity's roles and permissions, and the access links (group memberships, group roles, role
permissions), become the nodes and edges of identity.paths. Group, role and permission names are
local to an organization, so their node keys carry the organization; a group called "Ops" in one
organization is not the group called "Ops" in another, and an administrator role in one is not a
way into the other.

Only what can matter is added: an identity's own permissions only if they are escalation or
all-actions permissions (the rest cannot be on a path), and its roles only while in force. The
graph is built when asked for and never stored, like the checks, so a new import shows at once.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.repositories import PathRepository
from trustgrid.identity.paths import (
    Edge,
    Node,
    NodeSpec,
    PathResult,
    PrivilegeGraph,
    is_escalation_permission,
    key_of,
)
from trustgrid.identity.permissions import is_all_actions
from trustgrid.identity.standing_admin import is_admin_role

ADMIN_LABEL = "Administrator access"


def _scoped(organization_id: str, name: str) -> str:
    return f"{organization_id}|{name.strip().casefold()}"


@dataclass(frozen=True)
class BuiltGraph:
    graph: PrivilegeGraph
    identities: dict[str, Any]  # identity id -> light row
    links_loaded: bool
    has_data: frozenset[str]  # identity ids with at least one role, permission or membership


def build_graph(session: Session, settings: Settings, now: datetime) -> BuiltGraph:
    repo = PathRepository(session)
    extra_admin = frozenset(settings.admin_roles)
    extra_escalation = frozenset(settings.escalation_permissions)
    graph = PrivilegeGraph()
    identities = {r.id: r for r in repo.identities()}
    has_data: set[str] = set()

    def identity_spec(identity_id: str) -> NodeSpec:
        return "identity", identity_id, identities[identity_id].name

    def role_spec(organization: str, name: str) -> NodeSpec:
        spec = ("role", _scoped(organization, name), name.strip())
        if is_admin_role(name, extra_admin):
            graph.mark_target(graph.add_node(spec))
        return spec

    def permission_spec(organization: str, name: str) -> NodeSpec | None:
        """A permission node, or None when it cannot lead anywhere."""
        spec = ("permission", _scoped(organization, name), name.strip())
        if is_all_actions(name):
            graph.mark_target(graph.add_node(spec))
            return spec
        if is_escalation_permission(name, extra_escalation):
            admin = ("admin", _scoped(organization, "*"), ADMIN_LABEL)
            graph.add_edge(spec, admin, "escalates")
            graph.mark_target(key_of(*admin[:2]))
            return spec
        return None

    for row in repo.roles():
        if row.identity_id not in identities:
            continue
        has_data.add(row.identity_id)
        if row.expires_at is not None and row.expires_at <= now:
            continue  # an expired role is not a way in
        organization = identities[row.identity_id].organization_id
        graph.add_edge(
            identity_spec(row.identity_id), role_spec(organization, row.role), "has_role"
        )

    for row in repo.permissions():
        if row.identity_id not in identities:
            continue
        has_data.add(row.identity_id)
        spec = permission_spec(identities[row.identity_id].organization_id, row.permission)
        if spec is not None:
            graph.add_edge(identity_spec(row.identity_id), spec, "has_permission")

    links = repo.links()
    for link in links:
        organization = link.organization_id
        if link.from_type == "identity":
            if link.identity_id not in identities:
                continue
            has_data.add(link.identity_id)
            source: NodeSpec = identity_spec(link.identity_id)
        else:
            source = (link.from_type, _scoped(organization, link.from_ref), link.from_ref)
        if link.kind == "member_of":
            target: NodeSpec | None = ("group", _scoped(organization, link.to_ref), link.to_ref)
        elif link.kind == "has_role":
            target = role_spec(organization, link.to_ref)
        else:  # grants
            target = permission_spec(organization, link.to_ref)
        if target is not None:
            graph.add_edge(source, target, link.kind)
    return BuiltGraph(graph, identities, bool(links), frozenset(has_data))


_STEP = {
    "member_of": "{a} is a member of {b}",
    "has_role": "{a} holds the role {b}",
    "has_permission": "{a} holds {b}",
    "grants": "{a} carries {b}",
    "escalates": "{a} lets the holder reach {b}",
}


def steps_of(result: PathResult) -> list[str]:
    """The path in words, one line per edge."""
    labels = {n.key: n.label for n in result.nodes}
    return [_STEP[e.kind].format(a=labels[e.source], b=labels[e.target]) for e in result.edges]


def summary_of(nodes: list[Node]) -> str:
    return " → ".join(n.label for n in nodes)


def is_already_admin(result: PathResult) -> bool:
    """A path of one step: the identity holds an administrator role or an all-actions permission
    itself, so there is nothing to escalate."""
    return result.found and result.length == 1


__all__ = [
    "ADMIN_LABEL",
    "BuiltGraph",
    "Edge",
    "build_graph",
    "is_already_admin",
    "steps_of",
    "summary_of",
]
