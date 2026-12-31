"""What an integration or a vendor could reach if it were compromised (TRM-05).

Mounted before anything with a catch-all id. Each organization is answered on its own: an
integration of one organization never reaches the people or data of another.
"""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    BlastData,
    BlastIntegration,
    BlastOrganization,
    BlastRadiusResponse,
    ErrorResponse,
    ScopeCategory,
    ScopeRisk,
    TrustMapEdge,
    TrustMapNode,
    TrustMapResponse,
)
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.repositories import IdentityRepository
from trustgrid.trustmap.blast import blast_radius
from trustgrid.trustmap.graph import DEFAULT_MAX, MapItem, build_trust_map
from trustgrid.trustmap.service import blast_items_by_organization, judge_all

router = APIRouter(prefix="/trust", tags=["trust"])
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_READ))]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
}
_NOTE = (
    "Starts from every integration of a vendor (or one integration) and adds what they can "
    "create, and what those can create. Gives the data reachable (each category at the highest "
    "access any has), the systems, the people who authorised them, and whether a scope reaches "
    "everyone's data. A scope we do not recognise adds no data and is counted, so the radius is "
    "never smaller than the inventory shows. Switched-off integrations reach nothing."
)


@router.get(
    "/blast-radius",
    summary="What could be reached through a vendor or an integration",
    description=(
        _NOTE + " Give one of `vendor` or `integration`: with neither the answer is empty, "
        "with both it is refused."
    ),
    operation_id="blast_radius",
    response_model=BlastRadiusResponse,
    responses={**_AUTH_ERRORS, 422: {"model": ErrorResponse, "description": "Bad query"}},
)
def get_blast_radius(
    _auth: Viewer,
    session: DbSession,
    vendor: Annotated[
        str | None, Query(min_length=1, max_length=255, description="Any case")
    ] = None,
    integration: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
) -> BlastRadiusResponse:
    if vendor is not None and integration is not None:
        raise InvalidRequestError("Give one of vendor or integration, not both")
    people = IdentityRepository(session).people_by_organization()
    names = {o.id: o.name for o, _ in OrganizationRepository(session).list_with_counts()}
    found: list[BlastOrganization] = []
    by_organization = blast_items_by_organization(session)
    if vendor is None and integration is None:
        return BlastRadiusResponse(
            found=False, message="Give a vendor or an integration to look up", organizations=[]
        )
    for organization_id, items in sorted(by_organization.items()):
        result = blast_radius(items, vendor=vendor, integration_id=integration)
        if not result.found:
            continue
        found.append(
            BlastOrganization(
                organization_id=organization_id,
                organization=names.get(organization_id, organization_id),
                integrations=[
                    BlastIntegration(
                        id=r.id,
                        name=r.name,
                        vendor=r.vendor,
                        source=r.source,
                        via=r.via,
                        depth=r.depth,
                    )
                    for r in result.integrations
                ],
                data=[BlastData(category=c, access=a) for c, a in result.data.items()],
                systems=result.systems,
                users=result.users,
                organization_wide=result.organization_wide,
                organization_wide_scopes=result.organization_wide_scopes,
                identities_in_organization=people.get(organization_id, 0),
                unrecognised_scopes=result.unrecognised_scopes,
                risk=result.risk,
            )
        )
    if not found:
        what = "vendor" if vendor is not None else "integration"
        return BlastRadiusResponse(
            found=False,
            message=f"No integration is recorded for that {what}, or it is switched off",
            organizations=[],
        )
    return BlastRadiusResponse(found=True, message=None, organizations=found)


@router.get(
    "/map",
    summary="Owners, integrations and the data they reach, as a graph",
    description=(
        "The graph behind the trust map. Switched-off integrations are left out. An integration "
        "with no owner has no owner node and `ownership` is `none`; an owner the HR roster says "
        "left is `departed`. A scope we do not recognise reaches no data and is not drawn. When "
        "more integrations match than `max_integrations`, the riskiest are kept and "
        "`truncated` says so."
    ),
    operation_id="trust_map",
    response_model=TrustMapResponse,
    responses=_AUTH_ERRORS,
)
def get_trust_map(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    vendor: Annotated[str | None, Query(max_length=255, description="Exact, any case")] = None,
    risk: Annotated[ScopeRisk | None, Query(description="This risk or worse")] = None,
    category: Annotated[ScopeCategory | None, Query(description="Reaches this data")] = None,
    max_integrations: Annotated[int, Query(ge=5, le=300)] = DEFAULT_MAX,
) -> TrustMapResponse:
    judged, _ = judge_all(session, request.app.state.settings, datetime.now(UTC))
    names = {o.id: o.name for o, _n in OrganizationRepository(session).list_with_counts()}
    result = build_trust_map(
        [
            MapItem(
                id=j.row.id,
                organization_id=j.row.organization_id,
                source=j.row.source,
                external_id=j.row.external_id,
                vendor=j.row.vendor,
                name=j.row.name,
                owner=j.row.owner,
                ownership=j.analysis.ownership,
                worst_severity=j.analysis.findings[0].severity if j.analysis.findings else None,
                scopes=j.scopes,
                can_create=list(j.row.can_create or []),
            )
            for j in judged
            if j.row.enabled
        ],
        max_integrations=max_integrations,
        vendor=vendor,
        min_risk=risk,
        category=category,
    )
    return TrustMapResponse(
        nodes=[
            TrustMapNode(
                key=n.key,
                type=n.type,
                label=n.label,
                organization=names.get(n.organization_id, n.organization_id),
                risk=n.risk,
                ownership=n.ownership,
                severity=n.severity,
                integration_id=n.integration_id,
            )
            for n in result.nodes
        ],
        edges=[
            TrustMapEdge(source=e.source, target=e.target, kind=e.kind, access=e.access)
            for e in result.edges
        ],
        truncated=result.truncated,
        total_integrations=result.total_integrations,
        shown_integrations=result.shown_integrations,
    )
