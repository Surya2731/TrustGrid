"""The same person across directories (IDN-09). Mounted before the identity routes so that the
fixed paths here are not taken for an identity id."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    CorrelatedPerson,
    CorrelatedPersonPage,
    CorrelationAccount,
    CorrelationCandidate,
    CorrelationCandidatePage,
    CorrelationDecisionRequest,
    CorrelationDecisionResponse,
    CorrelationForgetRequest,
    CorrelationLinkItem,
    CorrelationSummaryResponse,
    ErrorResponse,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.db.repositories import CorrelationDecisionRepository, IdentityRepository
from trustgrid.identity.correlation import Account, Link
from trustgrid.identity.correlation_service import run_correlation

router = APIRouter(prefix="/identities", tags=["identities"])
log = get_logger("trustgrid.correlation")
Viewer = Annotated[AuthContext, Depends(require_permission(Permission.IDENTITIES_READ))]
Writer = Annotated[AuthContext, Depends(require_permission(Permission.IMPORTS_WRITE))]

_AUTH_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Role not allowed"},
}
_NOTE = (
    "People's accounts only (machines and AI agents are left out), compared inside one "
    "organization. Accounts are linked automatically only by a shared email address; names only "
    "ever produce a candidate with a confidence for an analyst to confirm. An analyst's decision "
    "wins on every run."
)


def _account(a: Account) -> CorrelationAccount:
    return CorrelationAccount(
        identity_id=a.identity_id,
        source=a.source,
        external_id=a.external_id,
        name=a.name,
        enabled=a.enabled,
    )


def _link(link: Link) -> CorrelationLinkItem:
    return CorrelationLinkItem(
        a=link.a, b=link.b, method=link.method, confidence=link.confidence, reason=link.reason
    )


@router.get(
    "/correlation",
    summary="People found in more than one directory",
    description="Each person with the accounts that belong to them, most accounts first. " + _NOTE,
    operation_id="list_correlated_people",
    response_model=CorrelatedPersonPage,
    responses=_AUTH_ERRORS,
)
def list_people(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    min_accounts: Annotated[int, Query(ge=1, le=50, description="1 lists everyone")] = 2,
    search: Annotated[str | None, Query(max_length=100, description="Name or login")] = None,
    source: Annotated[str | None, Query(max_length=64)] = None,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> CorrelatedPersonPage:
    result, _ = run_correlation(session, request.app.state.settings)
    needle = search.casefold() if search else None
    kept = [
        p
        for p in result.people
        if len(p.accounts) >= min_accounts
        and (source is None or source in p.sources)
        and (
            needle is None
            or any(
                needle in a.name.casefold() or needle in a.external_id.casefold()
                for a in p.accounts
            )
        )
    ]
    start = (page - 1) * page_size
    return CorrelatedPersonPage(
        items=[
            CorrelatedPerson(
                id=p.id,
                name=p.name,
                accounts=[_account(a) for a in p.accounts],
                sources=p.sources,
                links=[_link(link) for link in p.links],
                mixed_status=p.mixed_status,
            )
            for p in kept[start : start + page_size]
        ],
        total=len(kept),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/correlation-candidates",
    summary="Proposed links, with how sure each is",
    description=(
        "Pairs of accounts whose names agree but that nothing else ties together, most likely "
        "first. Not linked until an analyst confirms. " + _NOTE
    ),
    operation_id="list_correlation_candidates",
    response_model=CorrelationCandidatePage,
    responses=_AUTH_ERRORS,
)
def list_candidates(
    request: Request,
    _auth: Viewer,
    session: DbSession,
    page: Annotated[int, Query(ge=1, le=1_000_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> CorrelationCandidatePage:
    result, accounts = run_correlation(session, request.app.state.settings)
    by_id = {a.identity_id: a for a in accounts}
    start = (page - 1) * page_size
    return CorrelationCandidatePage(
        items=[
            CorrelationCandidate(
                a=_account(by_id[c.a]),
                b=_account(by_id[c.b]),
                method=c.method,
                confidence=c.confidence,
                reason=c.reason,
            )
            for c in result.candidates[start : start + page_size]
        ],
        total=len(result.candidates),
        page=page,
        page_size=page_size,
    )


@router.get(
    "/correlation-summary",
    summary="How many people, and how many accounts could be linked",
    description=_NOTE,
    operation_id="correlation_summary",
    response_model=CorrelationSummaryResponse,
    responses=_AUTH_ERRORS,
)
def correlation_summary(
    request: Request, _auth: Viewer, session: DbSession
) -> CorrelationSummaryResponse:
    settings = request.app.state.settings
    result, accounts = run_correlation(session, settings)
    several = [p for p in result.people if len(p.accounts) > 1]
    decisions = CorrelationDecisionRepository(session).all()
    return CorrelationSummaryResponse(
        accounts=len(accounts),
        sources=len({a.source for a in accounts}),
        people=len(result.people),
        people_in_several_directories=len(several),
        accounts_linked=sum(len(p.accounts) for p in several),
        candidates=len(result.candidates),
        mixed_status=sum(1 for p in several if p.mixed_status),
        linked_decisions=sum(1 for _a, _b, d in decisions if d == "linked"),
        unlinked_decisions=sum(1 for _a, _b, d in decisions if d != "linked"),
        candidate_threshold=settings.correlation_candidate_threshold,
    )


def _pairs(
    session: DbSession, identity_id: str, others: list[str]
) -> tuple[str, list[tuple[str, str]]]:
    if identity_id in others:
        raise InvalidRequestError("An account cannot be paired with itself")
    ids = {identity_id, *others}
    organizations = IdentityRepository(session).organizations_for(ids)
    if set(organizations) != ids:
        raise NotFoundError("One of the accounts was not found")
    if len(set(organizations.values())) != 1:
        raise InvalidRequestError("Accounts of different organizations are never correlated")
    return organizations[identity_id], [(identity_id, o) for o in dict.fromkeys(others)]


@router.post(
    "/correlation-decisions",
    summary="Say that accounts are, or are not, the same person",
    description=(
        "`linked` confirms a candidate; `unlinked` keeps the accounts apart on every later run, "
        "also when another account would join them. Needs the permission to import data."
    ),
    operation_id="save_correlation_decision",
    response_model=CorrelationDecisionResponse,
    responses={
        **_AUTH_ERRORS,
        404: {"model": ErrorResponse, "description": "An account was not found"},
    },
)
def save_decision(
    body: CorrelationDecisionRequest, auth: Writer, session: DbSession
) -> CorrelationDecisionResponse:
    organization, pairs = _pairs(session, body.identity_id, body.others)
    saved = CorrelationDecisionRepository(session).save(
        pairs, body.decision, organization_id=organization, user_id=auth.user.id
    )
    record(
        session,
        "correlation.decided",
        target_type="identity",
        target_id=body.identity_id,
        after={"decision": body.decision, "others": [o for _, o in pairs], "pairs": saved},
        organization_id=organization,
    )
    session.commit()
    log.info("correlation_decided", decision=body.decision, pairs=saved, user_id=auth.user.id)
    return CorrelationDecisionResponse(saved=saved)


@router.delete(
    "/correlation-decisions",
    summary="Take back a decision",
    description="The pair is judged by the rules again.",
    operation_id="forget_correlation_decision",
    response_model=CorrelationDecisionResponse,
    responses={**_AUTH_ERRORS, 404: {"model": ErrorResponse, "description": "Not found"}},
)
def forget_decision(
    body: CorrelationForgetRequest, auth: Writer, session: DbSession
) -> CorrelationDecisionResponse:
    organization, pairs = _pairs(session, body.identity_id, body.others)
    removed = CorrelationDecisionRepository(session).forget(pairs)
    record(
        session,
        "correlation.decision_removed",
        target_type="identity",
        target_id=body.identity_id,
        after={"others": [o for _, o in pairs], "pairs": removed},
        organization_id=organization,
    )
    session.commit()
    log.info("correlation_forgotten", pairs=removed, user_id=auth.user.id)
    return CorrelationDecisionResponse(saved=removed)
