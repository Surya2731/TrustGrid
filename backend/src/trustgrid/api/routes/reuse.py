"""Reused credentials (IDN-15). Mounted before the identity routes so that the fixed paths here are
not taken for an identity id."""

from collections import Counter
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    ErrorResponse,
    ReusedCredentialItem,
    ReusedCredentialPage,
    ReusedHolder,
    ReuseSummaryResponse,
)
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.identity.reuse_service import scan_reuse

router = APIRouter(prefix="/identities", tags=["identities"])
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_READ))]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
}
_NOTE = (
    "Needs credentials imported with a `fingerprint` (a hash of the secret, computed where the "
    "secret lives; a secret is refused). Only the first 12 characters of a hash are ever sent. "
    "Credentials with no fingerprint are not compared, and organizations never compare with each "
    "other."
)
RuleName = Literal["credential.reused_across_environments", "credential.reused_across_systems"]
_MAX_SHARED = 10


@router.get(
    "/reused-credentials",
    summary="Credentials whose secret is also held somewhere else",
    description=(
        "One row for each account that holds a reused credential, worst first (critical, high, "
        "medium). `credential.reused_across_environments`: the same secret in production and a "
        "non-production environment. `credential.reused_across_systems`: shared by several "
        "accounts or systems. " + _NOTE
    ),
    operation_id="list_reused_credentials",
    response_model=ReusedCredentialPage,
    responses=_AUTH_ERRORS,
)
def list_reused_credentials(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    severity: Annotated[Literal["critical", "high", "medium"] | None, Query()] = None,
    rule: Annotated[RuleName | None, Query()] = None,
    source: Annotated[str | None, Query(max_length=64, description="Source tag")] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ReusedCredentialPage:
    groups, _ = scan_reuse(session, request.app.state.settings, datetime.now(UTC))
    rows = [
        (g, h)
        for g in groups
        if (severity is None or g.severity == severity) and (rule is None or g.rule == rule)
        for h in g.holders
        if source is None or h.source == source
    ]
    start = (page - 1) * page_size
    return ReusedCredentialPage(
        items=[
            ReusedCredentialItem(
                identity_id=h.identity_id,
                name=h.name,
                external_id=h.external_id,
                source=h.source,
                privileged=h.privileged,
                credential_id=h.credential_id,
                type=h.type,
                environment=h.environment,
                rule=g.rule,
                severity=g.severity,
                fingerprint=g.fingerprint,
                reason=g.reason,
                recommendation=g.recommendation,
                shared_with=[
                    ReusedHolder(
                        identity_id=o.identity_id,
                        name=o.name,
                        external_id=o.external_id,
                        source=o.source,
                        environment=o.environment,
                    )
                    for o in g.holders
                    if (o.identity_id, o.credential_id) != (h.identity_id, h.credential_id)
                ][:_MAX_SHARED],
            )
            for g, h in rows[start : start + page_size]
        ],
        total=len(rows),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/reuse-summary",
    summary="How many credentials are reused, and what that rests on",
    description=(
        "`fingerprints_loaded` false means no credential has a fingerprint, so nothing was "
        "compared: zero reused is then unknown, not clean. " + _NOTE
    ),
    operation_id="reused_credentials_summary",
    response_model=ReuseSummaryResponse,
    responses=_AUTH_ERRORS,
)
def reuse_summary(request: Request, _auth: Viewer, session: DbSession) -> ReuseSummaryResponse:
    groups, fingerprinted = scan_reuse(session, request.app.state.settings, datetime.now(UTC))
    by_rule = Counter(g.rule for g in groups)
    return ReuseSummaryResponse(
        fingerprints_loaded=fingerprinted > 0,
        fingerprinted=fingerprinted,
        groups=len(groups),
        identities_affected=len({h.identity_id for g in groups for h in g.holders}),
        by_rule={
            "credential.reused_across_environments": by_rule[
                "credential.reused_across_environments"
            ],
            "credential.reused_across_systems": by_rule["credential.reused_across_systems"],
        },
        by_severity=dict(Counter(g.severity for g in groups)),
    )
