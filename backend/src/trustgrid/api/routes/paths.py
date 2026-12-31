"""Privilege escalation paths (IDN-10). Mounted before the identity routes so that the fixed
paths here are not taken for an identity id."""

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    ErrorResponse,
    EscalationItem,
    EscalationPage,
    EscalationReport,
    EscalationSummaryResponse,
    PathEdgeItem,
    PathNodeItem,
    PrivilegeGraphResponse,
)
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import NotFoundError
from trustgrid.db.repositories import IdentityRepository
from trustgrid.identity.path_service import (
    BuiltGraph,
    build_graph,
    is_already_admin,
    steps_of,
    summary_of,
)
from trustgrid.identity.paths import PathResult, key_of

router = APIRouter(prefix="/identities", tags=["identities"])
graph_router = APIRouter(prefix="/privilege-graph", tags=["identities"])
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_READ))]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
}
_NOTE = (
    "The graph is built from each identity's roles (while in force) and permissions, and from "
    "the access links imported with import_type=access_links (group memberships, group roles, "
    "role permissions). An identity with none of that is unknown, not clean. Equal-length paths "
    "are broken the same way every time. Searches stop at TRUSTGRID_PATH_MAX_DEPTH steps. "
    "Permissions that let the holder grant themselves administrator access are listed in the "
    "documentation and extended with TRUSTGRID_ESCALATION_PERMISSIONS."
)


def _nodes(result: PathResult, built: BuiltGraph) -> list[PathNodeItem]:
    targets = built.graph.targets
    return [
        PathNodeItem(key=n.key, type=n.type, label=n.label, target=n.key in targets)
        for n in result.nodes
    ]


def _edges(result: PathResult) -> list[PathEdgeItem]:
    return [PathEdgeItem(source=e.source, target=e.target, kind=e.kind) for e in result.edges]


@router.get(
    "/escalation-paths",
    summary="Identities that can reach administrator access, and how",
    description=(
        "Each identity's shortest path to administrator access, shortest first. By default only "
        "those who are not administrators already (`status=path`); `status=admin` lists the ones "
        "who hold it themselves. " + _NOTE
    ),
    operation_id="list_escalation_paths",
    response_model=EscalationPage,
    responses=_AUTH_ERRORS,
)
def list_escalation_paths(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    status: Annotated[Literal["path", "admin"], Query()] = "path",
    max_length: Annotated[int | None, Query(ge=1, le=50)] = None,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> EscalationPage:
    settings = request.app.state.settings
    built = build_graph(session, settings, datetime.now(UTC))
    paths = built.graph.paths_to_targets(settings.path_max_depth)
    rows = []
    for identity_id, row in built.identities.items():
        result = paths.get(key_of("identity", identity_id))
        if result is None or (source is not None and row.source != source):
            continue
        if (status == "admin") != is_already_admin(result):
            continue
        if max_length is not None and (result.length or 0) > max_length:
            continue
        rows.append((result.length or 0, row.name.lower(), identity_id, row, result))
    rows.sort(key=lambda r: r[:3])
    start = (page - 1) * page_size
    return EscalationPage(
        items=[
            EscalationItem(
                identity_id=identity_id,
                name=row.name,
                external_id=row.external_id,
                source=row.source,
                enabled=row.enabled,
                status=status,
                length=length,
                via=result.nodes[1].label,
                summary=summary_of(result.nodes),
            )
            for length, _name, identity_id, row, result in rows[start : start + page_size]
        ],
        total=len(rows),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/escalation-summary",
    summary="How many identities can reach administrator access",
    description=(
        "Counts by outcome, and how much the answer rests on: `links_loaded` false means no "
        "group, group-role or role-permission data exists, so only direct roles and permissions "
        "could be followed. " + _NOTE
    ),
    operation_id="escalation_summary",
    response_model=EscalationSummaryResponse,
    responses=_AUTH_ERRORS,
)
def escalation_summary(
    request: Request, _auth: Viewer, session: DbSession
) -> EscalationSummaryResponse:
    settings = request.app.state.settings
    built = build_graph(session, settings, datetime.now(UTC))
    limited = built.graph.paths_to_targets(settings.path_max_depth)
    unlimited = built.graph.paths_to_targets(10_000)
    admin = with_path = no_path = too_long = unknown = 0
    lengths = []
    for identity_id in built.identities:
        key = key_of("identity", identity_id)
        if key in limited:
            if is_already_admin(limited[key]):
                admin += 1
            else:
                with_path += 1
                lengths.append(limited[key].length or 0)
        elif key in unlimited:
            too_long += 1
        elif identity_id in built.has_data:
            no_path += 1
        else:
            unknown += 1
    return EscalationSummaryResponse(
        identities=len(built.identities),
        with_path=with_path,
        already_admin=admin,
        no_path=no_path,
        too_long=too_long,
        unknown=unknown,
        shortest=min(lengths, default=None),
        longest=max(lengths, default=None),
        links_loaded=built.links_loaded,
        max_depth=settings.path_max_depth,
        graph_nodes=built.graph.node_count,
        graph_edges=built.graph.edge_count,
    )


@router.get(
    "/{identity_id}/escalation-path",
    summary="The shortest path from one identity to administrator access",
    description=(
        "`status` says what was found (admin, path, none, too_long or unknown); `nodes`, `edges` "
        "and `steps` are the path itself. " + _NOTE
    ),
    operation_id="get_identity_escalation_path",
    response_model=EscalationReport,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "No such identity"}},
)
def get_escalation_path(
    identity_id: str, request: Request, _auth: Viewer, session: DbSession
) -> EscalationReport:
    if IdentityRepository(session).get(identity_id) is None:
        raise NotFoundError("Identity not found")
    settings = request.app.state.settings
    built = build_graph(session, settings, datetime.now(UTC))
    result = built.graph.shortest_path(key_of("identity", identity_id), settings.path_max_depth)
    if result.found:
        status = "admin" if is_already_admin(result) else "path"
    elif result.depth_limited:
        status = "too_long"
    elif identity_id in built.has_data:
        status = "none"
    else:
        status = "unknown"
    return EscalationReport(
        identity_id=identity_id,
        status=status,
        length=result.length,
        nodes=_nodes(result, built),
        edges=_edges(result),
        steps=steps_of(result),
        depth_limited=result.depth_limited,
        max_depth=settings.path_max_depth,
    )


@graph_router.get(
    "",
    summary="The escalation paths as a graph to draw",
    description=(
        "The union of the shortest escalation paths, shortest first, while it stays within "
        "`max_nodes` (the first path is always shown); `truncated` says some were left out. "
        "With `identity`, only that identity's path. "
        "Nodes and edges are sorted, so the same data always draws the same picture. " + _NOTE
    ),
    operation_id="get_privilege_graph",
    response_model=PrivilegeGraphResponse,
    responses=_AUTH_ERRORS,
)
def get_privilege_graph(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    identity: Annotated[str | None, Query(max_length=64, description="Only this identity")] = None,
    max_nodes: Annotated[int, Query(ge=5, le=2000)] = 300,
) -> PrivilegeGraphResponse:
    settings = request.app.state.settings
    built = build_graph(session, settings, datetime.now(UTC))
    paths = built.graph.paths_to_targets(settings.path_max_depth)
    if identity is not None:
        key = key_of("identity", identity)
        chosen = [(key, paths[key])] if key in paths else []
    else:
        chosen = sorted(
            (
                (k, r)
                for k, r in paths.items()
                if not is_already_admin(r)  # those who already are admin have nothing to show
            ),
            key=lambda kr: (
                kr[1].length or 0,
                built.identities[kr[0].split(":", 1)[1]].name.lower(),
                kr[0],
            ),
        )
    node_keys: dict[str, PathNodeItem] = {}
    edges: dict[tuple[str, str], PathEdgeItem] = {}
    total_nodes: set[str] = set()
    shown = 0
    for _key, result in chosen:
        keys = {n.key for n in result.nodes}
        total_nodes |= keys
        if shown and len(node_keys.keys() | keys) > max_nodes:
            continue  # too big for the picture; a smaller one may still fit
        shown += 1
        for node in _nodes(result, built):
            node_keys[node.key] = node
        for edge in _edges(result):
            edges[(edge.source, edge.target)] = edge
    return PrivilegeGraphResponse(
        nodes=[node_keys[k] for k in sorted(node_keys)],
        edges=[edges[k] for k in sorted(edges)],
        truncated=shown < len(chosen),
        total_paths=len(chosen),
        shown_paths=shown,
        total_nodes=len(total_nodes),
        max_nodes=max_nodes,
        max_depth=settings.path_max_depth,
    )
