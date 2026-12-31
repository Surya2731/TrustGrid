"""IDN-10: a graph of who can become what, and the shortest path to administrator access.

Nodes are identities, groups, roles, permissions and one virtual "administrator access" node.
Edges say "can become or use":

* `member_of`: an identity or a group is a member of a group (groups can nest, even in a circle);
* `has_role`: an identity or a group holds a role;
* `has_permission`: an identity holds a permission directly;
* `grants`: a role carries a permission;
* `escalates`: a permission that lets its holder give themselves administrator access
  (writing a policy, attaching one, creating an access key for someone else, and so on).

A path ends at a *target*: an administrator role, an all-actions permission, or the virtual
administrator node. The shortest path from an identity is the quickest way to reach one. A path of
length 1 means the identity already holds administrator access; longer ones are escalation paths.

Rules that keep it honest:

* Equal-length paths are broken the same way every time (the smallest node keys win), so the same
  data always draws the same picture and a path never changes on reload.
* Searches stop at a depth limit (12 by default) and say so, so a very long chain is reported as
  "too long to follow", not silently dropped.
* Cycles and groups nested in themselves cannot make a search loop.
* Names match without regard to case or surrounding blanks.

Pure code: no database, no clock, no settings.
"""

from collections import deque
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

NodeType = str  # identity, group, role, permission or admin
DEFAULT_MAX_DEPTH = 12

# Permissions that let the holder grant themselves (or someone they control) administrator access,
# from published research on cloud privilege escalation. A service wildcard such as "iam:*"
# includes them. TRUSTGRID_ESCALATION_PERMISSIONS adds more.
ESCALATION_PERMISSIONS: frozenset[str] = frozenset(
    {
        "iam:createpolicyversion",
        "iam:setdefaultpolicyversion",
        "iam:passrole",
        "iam:createaccesskey",
        "iam:createloginprofile",
        "iam:updateloginprofile",
        "iam:attachuserpolicy",
        "iam:attachgrouppolicy",
        "iam:attachrolepolicy",
        "iam:putuserpolicy",
        "iam:putgrouppolicy",
        "iam:putrolepolicy",
        "iam:addusertogroup",
        "iam:updateassumerolepolicy",
        "rolemanagement.readwrite.directory",
        "approleassignment.readwrite.all",
        "application.readwrite.all",
        "directory.readwrite.all",
    }
)


def is_escalation_permission(permission: str, extra: frozenset[str] = frozenset()) -> bool:
    """Whether holding this permission lets someone reach administrator access. `extra` holds
    lower-case whole names."""
    plain = permission.strip().lower()
    if not plain:
        return False
    known = ESCALATION_PERMISSIONS | extra
    if plain in known:
        return True
    return "*" in plain and any(fnmatchcase(name, plain) for name in known)


def key_of(node_type: NodeType, ref: str) -> str:
    """The key of a node: its type and its name without case or surrounding blanks."""
    return f"{node_type}:{ref.strip().casefold()}"


@dataclass(frozen=True)
class Node:
    key: str
    type: NodeType
    label: str  # what to show: the first spelling seen


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    kind: str


@dataclass(frozen=True)
class PathResult:
    found: bool
    length: int | None = None  # edges from the identity to the target
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    depth_limited: bool = False  # not found, but the search stopped at the depth limit


NodeSpec = tuple[NodeType, str, str]  # type, name, label


class PrivilegeGraph:
    def __init__(self) -> None:
        self._nodes: dict[str, Node] = {}
        self._out: dict[str, dict[str, str]] = {}
        self._in: dict[str, dict[str, str]] = {}
        self._targets: set[str] = set()

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return sum(len(targets) for targets in self._out.values())

    def add_node(self, spec: NodeSpec) -> str:
        node_type, ref, label = spec
        key = key_of(node_type, ref)
        if key not in self._nodes:
            self._nodes[key] = Node(key, node_type, label.strip() or ref.strip())
        return key

    def add_edge(self, source: NodeSpec, target: NodeSpec, kind: str) -> None:
        a, b = self.add_node(source), self.add_node(target)
        self._out.setdefault(a, {}).setdefault(b, kind)
        self._in.setdefault(b, {}).setdefault(a, kind)

    @property
    def targets(self) -> frozenset[str]:
        return frozenset(self._targets)

    def mark_target(self, key: str) -> None:
        self._targets.add(key)

    def node(self, key: str) -> Node | None:
        return self._nodes.get(key)

    def nodes(self) -> list[Node]:
        return sorted(self._nodes.values(), key=lambda n: n.key)

    def _result(self, keys: list[str]) -> PathResult:
        return PathResult(
            True,
            len(keys) - 1,
            [self._nodes[k] for k in keys],
            [Edge(a, b, self._out[a][b]) for a, b in zip(keys, keys[1:], strict=False)],
        )

    def shortest_path(self, start: str, max_depth: int = DEFAULT_MAX_DEPTH) -> PathResult:
        """The shortest path from `start` to any target; among equals, the one whose node keys
        sort first. Breadth first, so every node is looked at once and cycles end."""
        if start not in self._nodes:
            return PathResult(False)
        parent: dict[str, str | None] = {start: None}
        level = [start]
        for _ in range(max_depth):
            following: list[str] = []
            for current in level:
                for neighbour in sorted(self._out.get(current, ())):
                    if neighbour in parent:
                        continue
                    parent[neighbour] = current
                    if neighbour in self._targets:
                        keys = [neighbour]
                        while (up := parent[keys[-1]]) is not None:
                            keys.append(up)
                        return self._result(keys[::-1])
                    following.append(neighbour)
            level = following
            if not level:
                return PathResult(False)
        return PathResult(False, depth_limited=bool(level))

    def paths_to_targets(self, max_depth: int = DEFAULT_MAX_DEPTH) -> dict[str, PathResult]:
        """The shortest path of every identity that has one, in one pass: how far each node is
        from a target (searching backwards from the targets), then each identity's path is walked
        forwards, always to the smallest key one step closer. Same answers as `shortest_path`."""
        distance = dict.fromkeys(self._targets & self._nodes.keys(), 0)
        queue = deque(sorted(distance))
        while queue:
            current = queue.popleft()
            if distance[current] >= max_depth:
                continue
            for before in sorted(self._in.get(current, ())):
                if before not in distance:
                    distance[before] = distance[current] + 1
                    queue.append(before)
        # The rest of a path depends only on where it is now, so it is worked out once per node
        # and shared by everyone who passes through (thousands of members of one group).
        tails: dict[str, tuple[list[Node], list[Edge]]] = {}

        def tail(start: str) -> tuple[list[Node], list[Edge]]:
            pending: list[str] = []
            here = start
            while here not in tails and distance[here] > 0:
                pending.append(here)
                here = min(n for n in self._out[here] if distance.get(n) == distance[here] - 1)
            if here not in tails:
                tails[here] = ([self._nodes[here]], [])
            for key in reversed(pending):
                after = min(n for n in self._out[key] if distance.get(n) == distance[key] - 1)
                nodes, edges = tails[after]
                tails[key] = (
                    [self._nodes[key], *nodes],
                    [Edge(key, after, self._out[key][after]), *edges],
                )
            return tails[start]

        found: dict[str, PathResult] = {}
        for key, node in self._nodes.items():
            if node.type != "identity" or key in self._targets or key not in distance:
                continue
            nodes, edges = tail(key)
            found[key] = PathResult(True, len(edges), nodes, edges)
        return found
