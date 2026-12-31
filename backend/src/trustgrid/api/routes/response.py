"""Playbooks, runs, elevation, verification and exposure ranking (RSP-01 to 04, 07, 08, IDN-14)."""

from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.schemas_exposure import AssetFinding, InfraAsset
from trustgrid.api.schemas_response import (
    Elevation,
    ElevationCreate,
    ElevationPage,
    ElevationStatus,
    ExposureRanking,
    Playbook,
    PlaybookList,
    PlaybookStep,
    RankedAsset,
    RankReason,
    Reason,
    ResponseStop,
    ResponseStopChange,
    RunAction,
    RunCreate,
    RunDetail,
    RunPage,
    RunStatus,
    RunSummary,
    SimulatedTarget,
    SimulatedTargetPage,
    TargetKind,
    Verification,
    VerificationComplete,
    VerificationCreate,
    VerificationPage,
)
from trustgrid.audit.recorder import actor_of
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import ForbiddenError, InvalidRequestError, NotFoundError
from trustgrid.db.elevation_repository import ElevationRepository
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.incident_repository import reference as incident_reference
from trustgrid.db.models import ElevationRecord, VerificationRecord
from trustgrid.db.response_repository import ResponseRepository, RunRow, run_reference
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.db.verification_repository import STATUSES as VERIFICATION_STATUSES
from trustgrid.db.verification_repository import VerificationRepository
from trustgrid.elevation.beneficiary import own_accounts
from trustgrid.elevation.service import TOO_OLD, ElevationService, is_own, is_too_old
from trustgrid.exposure.ranking import Exposed, rank
from trustgrid.exposure.service import AssetView, infrastructure
from trustgrid.incidents.privacy import hidden_action, hidden_check
from trustgrid.response import stop
from trustgrid.response.adapters import Registry
from trustgrid.response.live.side import is_on
from trustgrid.response.marks import plain, shown
from trustgrid.response.runs import RunService, reject, stop_run
from trustgrid.response.store import Entry
from trustgrid.response.worker import runtime_of
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role
from trustgrid.verification.action import ACTIONS, in_words
from trustgrid.verification.service import (
    ProtectedAccountError,
    VerificationService,
    status_at,
)

router = APIRouter(tags=["response"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.RESPONSE_READ))]
Runner = Annotated[AuthContext, Depends(require_permission(Permission.RESPONSE_RUN))]
Approver = Annotated[AuthContext, Depends(require_permission(Permission.RESPONSE_APPROVE))]
ExposureReader = Annotated[AuthContext, Depends(require_permission(Permission.SUPPLY_READ))]
Page = Annotated[int, Query(ge=1)]
PageSize = Annotated[int, Query(ge=1, le=200)]
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "Not found"}}
_MOVE = {**_ONE, 409: {"model": ErrorResponse, "description": "Not possible in its present state"}}

PLATFORM_TEAM = "Platform team"
MAX_OFFSET = 1_000_000  # a page further on than this is empty anyway; SQLite's integers end


class _Names:
    """How people are named to the reader, as on the incident page: an organization's own users
    see each other, and everybody else is the platform team."""

    def __init__(self, session: DbSession, auth: AuthContext) -> None:
        mine = auth.user.organization_id if auth.user.role in ORGANIZATION_ROLES else None
        self._own = None if mine is None else IncidentRepository(session).people_of(mine)

    def __call__(self, email: str | None) -> str | None:
        return email if email is None or self._own is None or email in self._own else PLATFORM_TEAM


def _runs(request: Request, session: DbSession) -> RunService:
    runtime = runtime_of(request.app)
    runtime.store.entries()  # read what changed now, before the caller takes the lock
    return RunService(
        session, runtime.settings, runtime.store, runtime.adapters,
        ready=runtime.ready, side=runtime.live,
    )  # fmt: skip


def _playbook(entry: Entry, adapters: Registry) -> Playbook:
    found = entry.playbook
    return Playbook(
        id=entry.id,
        name=entry.file if found is None else found.name,
        description="" if found is None else found.description.strip(),
        version=entry.version,
        source=entry.source,
        mode="manual" if found is None else found.mode,
        trigger="" if found is None else found.trigger.words(),
        steps=[]
        if found is None
        else [
            PlaybookStep(
                name=step.title,
                action=step.action,
                target=step.channel or ""
                if step.target is None
                else f"${{incident.{step.target}}}",
                condition=None if step.when is None else step.when.text,
                timeout_seconds=step.timeout,
                on_error=step.on_error or found.on_error,
                reversible=adapters[step.action].reversible,
            )
            for step in found.steps
        ],
        problem=entry.problem,
    )


# A run on an incident about registered people, for a reader who may not see them.
_LESS: dict[str, Any] = {"decision_reason": None, "blocked_reasons": []}


def _summary(row: RunRow, name: _Names, less: bool) -> dict[str, Any]:
    run = row.run
    names = set(RunSummary.model_fields) - {
        "reference", "incident_reference", "requested_by", "decided_by", "can_roll_back",
    }  # fmt: skip
    return {
        **{field: getattr(run, field) for field in names},
        "reference": run_reference(run.number),
        "incident_reference": None
        if row.incident_number is None
        else incident_reference(row.incident_number),
        "requested_by": name(run.requested_by),
        "decided_by": name(run.decided_by),
        "can_roll_back": row.undoable,
        **(_LESS if less else {}),
    }


def _detail(session: DbSession, auth: AuthContext, run_id: str) -> RunDetail:
    repository = ResponseRepository(session)
    row = repository.row(run_id)
    if row is None:
        raise NotFoundError("Run not found")
    names = set(RunAction.model_fields) - {"before", "after"}
    less = bool(IncidentRepository(session).told_less([row.run.incident_id]))
    return RunDetail(
        **_summary(row, _Names(session, auth), less),
        actions=[
            RunAction(
                **{
                    **{field: getattr(action, field) for field in names},
                    "before": shown(action.before),
                    "after": shown(action.after),
                    **(
                        hidden_action(action.target_kind, action.target, action.reason)
                        if less
                        else {}
                    ),
                }
            )
            for action in repository.actions(run_id)
        ],
    )


@router.get(
    "/playbooks",
    summary="Playbooks that can be run",
    operation_id="list_playbooks",
    response_model=PlaybookList,
    responses=_ERRORS,
)
def list_playbooks(request: Request, _: Reader) -> PlaybookList:
    runtime = runtime_of(request.app)
    return PlaybookList(
        items=[_playbook(entry, runtime.adapters) for entry in runtime.store.entries()],
        action_mode=runtime.settings.action_mode,
        simulated=not is_on(runtime.settings),
    )


@router.post(
    "/playbooks/{playbook_id}/run",
    status_code=202,
    summary="Ask for a run, or a dry run",
    operation_id="run_playbook",
    response_model=RunDetail,
    responses=_MOVE,
)
def run_playbook(
    request: Request, auth: Runner, session: DbSession, playbook_id: str, body: RunCreate
) -> RunDetail:
    service = _runs(request, session)
    looked = None
    if body.live:  # before the lock: the real systems take their time
        looked = service.look(playbook_id, body.incident_id, dry_run=body.dry_run)
    with bulk_write_lock:  # an import may be writing: wait for it instead of failing
        run = service.ask(
            playbook_id, body.incident_id, datetime.now(UTC), dry_run=body.dry_run, looked=looked
        )
        session.commit()
    return _detail(session, auth, run.id)


@router.get(
    "/runs",
    summary="Playbook runs, newest first",
    operation_id="list_runs",
    response_model=RunPage,
    responses=_ERRORS,
)
def list_runs(
    auth: Reader,
    session: DbSession,
    status: Annotated[RunStatus | None, Query()] = None,
    incident_id: Annotated[str | None, Query(max_length=36)] = None,
    page: Page = 1,
    page_size: PageSize = 50,
) -> RunPage:
    found = ResponseRepository(session).page(
        status, incident_id, min((page - 1) * page_size, MAX_OFFSET), page_size
    )
    name = _Names(session, auth)
    less = IncidentRepository(session).told_less(row.run.incident_id for row in found.items)
    return RunPage(
        items=[
            RunSummary(**_summary(row, name, row.run.incident_id in less)) for row in found.items
        ],
        total=found.total,
        page=page,
        page_size=page_size,
        by_status=found.by_status,
    )


@router.get(
    "/runs/{run_id}",
    summary="One run with its steps",
    operation_id="get_run",
    response_model=RunDetail,
    responses=_ONE,
)
def get_run(auth: Reader, session: DbSession, run_id: str) -> RunDetail:
    return _detail(session, auth, run_id)


@router.post(
    "/runs/{run_id}/approve",
    summary="Approve a waiting run and start it",
    operation_id="approve_run",
    response_model=RunDetail,
    responses=_MOVE,
)
def approve_run(request: Request, auth: Approver, session: DbSession, run_id: str) -> RunDetail:
    service = _runs(request, session)
    looked = service.look_again(run_id)  # before the lock, as above
    with bulk_write_lock:
        service.approve(run_id, datetime.now(UTC), looked)
        session.commit()  # before it starts: a worker reads what is stored
    runtime_of(request.app).begin(run_id)
    return _detail(session, auth, run_id)


@router.post(
    "/runs/{run_id}/reject",
    summary="Reject a waiting run",
    operation_id="reject_run",
    response_model=RunDetail,
    responses=_MOVE,
)
def reject_run(auth: Approver, session: DbSession, run_id: str, body: Reason) -> RunDetail:
    with bulk_write_lock:
        reject(session, run_id, body.reason, datetime.now(UTC))
        session.commit()
    return _detail(session, auth, run_id)


@router.post(
    "/runs/{run_id}/stop",
    summary="Stop one run: a waiting one is rejected, a running one ends after its present step",
    operation_id="stop_run",
    response_model=RunDetail,
    responses=_MOVE,
)
def stop_one_run(
    request: Request, auth: Runner, session: DbSession, run_id: str, body: Reason
) -> RunDetail:
    approver = Permission.RESPONSE_APPROVE in permissions_of(auth.user.role)
    engine = runtime_of(request.app).engine
    with bulk_write_lock:
        stop_run(session, engine, run_id, body.reason, datetime.now(UTC), approver=approver)
        session.commit()
    return _detail(session, auth, run_id)


def _stop_out(session: DbSession, auth: AuthContext) -> ResponseStop:
    found = stop.current(session)
    return ResponseStop(
        stopped=found.stopped,
        since=found.since,
        by=_Names(session, auth)(found.by),
        reason=found.reason,
    )


@router.get(
    "/response/stop",
    summary="Whether the emergency stop is on",
    operation_id="get_response_stop",
    response_model=ResponseStop,
    responses=_ERRORS,
)
def get_response_stop(auth: Reader, session: DbSession) -> ResponseStop:
    return _stop_out(session, auth)


@router.put(
    "/response/stop",
    summary="Switch the emergency stop on, or lift it",
    operation_id="set_response_stop",
    response_model=ResponseStop,
    responses=_ERRORS,
)
def set_response_stop(
    request: Request, auth: Approver, session: DbSession, body: ResponseStopChange
) -> ResponseStop:
    """It is for all organizations, so only the platform's own people switch it on, and only an
    administrator lifts it."""
    if auth.user.role in ORGANIZATION_ROLES or (not body.stopped and auth.user.role != Role.ADMIN):
        raise ForbiddenError
    reason = body.reason.strip()
    if not reason:
        raise InvalidRequestError("Say why")
    brake = runtime_of(request.app).brake
    with brake.pulling() if body.stopped else nullcontext(), bulk_write_lock:
        stop.change(session, body.stopped, reason, datetime.now(UTC))
        session.commit()
    return _stop_out(session, auth)


@router.post(
    "/runs/{run_id}/rollback",
    summary="Undo what a run changed, where possible",
    operation_id="roll_back_run",
    response_model=RunDetail,
    responses=_MOVE,
)
def roll_back_run(
    request: Request, auth: Approver, session: DbSession, run_id: str, body: Reason
) -> RunDetail:
    if ResponseRepository(session).run(run_id) is None:  # of this organization, that is
        raise NotFoundError("Run not found")
    runtime_of(request.app).engine.undo(run_id, body.reason, actor_of(session))
    return _detail(session, auth, run_id)


@router.get(
    "/simulated-targets",
    summary="State of the simulated systems",
    operation_id="list_simulated_targets",
    response_model=SimulatedTargetPage,
    responses=_ERRORS,
)
def list_simulated_targets(
    _: Reader,
    session: DbSession,
    kind: Annotated[TargetKind | None, Query()] = None,
    search: Annotated[str | None, Query(max_length=255)] = None,
    page: Page = 1,
    page_size: PageSize = 50,
) -> SimulatedTargetPage:
    rows, total = ResponseRepository(session).target_page(
        kind, search, min((page - 1) * page_size, MAX_OFFSET), page_size
    )
    return SimulatedTargetPage(
        items=[
            SimulatedTarget(
                organization_id=row.organization_id,
                kind=cast(TargetKind, row.kind),
                ref=row.ref,
                state=plain(row.state),
                changed_by_run=row.changed_by_run,
                updated_at=row.updated_at,
            )
            for row in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
    )


def _may_approve(
    session: DbSession, auth: AuthContext, records: list[ElevationRecord], now: datetime
) -> set[str]:
    """Which of these requests this reader may approve, as ElevationService.approve judges it."""
    if Permission.RESPONSE_APPROVE not in permissions_of(auth.user.role):
        return set()
    waiting = [
        r
        for r in records
        if r.status == "pending"
        and not is_too_old(r, now)
        and not is_own(r, auth.user.id, auth.user.email)
    ]
    accounts = {r.identity_id for r in waiting if r.identity_id is not None}
    mine = own_accounts(session, accounts, auth.user.email)
    return {r.id for r in waiting if r.identity_id not in mine}


def _elevation(
    session: DbSession, auth: AuthContext, record: ElevationRecord, now: datetime
) -> Elevation:
    may = record.id in _may_approve(session, auth, [record], now)
    return _shown(_Names(session, auth), record, record.status, now, may)


def _shown(
    name: _Names, record: ElevationRecord, status: str, now: datetime, may_approve: bool
) -> Elevation:
    plain_fields = set(Elevation.model_fields) - {
        "status", "requested_by", "decided_by", "decision_reason", "can_decide",
    }  # fmt: skip
    return Elevation(
        **{field: getattr(record, field) for field in plain_fields},
        status=cast(ElevationStatus, status),
        requested_by=name(record.requested_by) or PLATFORM_TEAM,
        decided_by=name(record.decided_by),
        decision_reason=TOO_OLD if is_too_old(record, now) else record.decision_reason,
        can_decide=may_approve,
    )


def _verification(
    name: _Names,
    record: VerificationRecord,
    now: datetime,
    known: set[tuple[str, str]] | None = None,
) -> Verification:
    """`known`: for a reader who may not see registered people, the subjects that are identities."""
    plain_fields = set(Verification.model_fields) - {
        "status", "created_by", "completed_by", "action",
    }  # fmt: skip
    values = {field: getattr(record, field) for field in plain_fields}
    about = record.subject
    if known is not None:
        # That somebody is hired is about the person, whoever else they are.
        account = (
            record.request_type != "remote_hire"
            and (record.organization_id, record.subject) in known
        )
        values |= hidden_check(record.note, record.evidence, account=account)
        about = record.subject if account else "this account"
    return Verification(
        **values,
        status=cast(Any, status_at(record, now)),
        created_by=name(record.created_by) or PLATFORM_TEAM,
        completed_by=name(record.completed_by),
        action=in_words(record.request_type, about),
    )


def _asset(view: AssetView) -> InfraAsset:
    plain_fields = set(InfraAsset.model_fields) - {"last_event_at", "findings"}
    return InfraAsset(
        **{field: getattr(view.record, field) for field in plain_fields},
        last_event_at=view.last_event_at,
        findings=[AssetFinding.model_validate(f, from_attributes=True) for f in view.findings],
    )


def _exposed(view: AssetView) -> Exposed:
    codes = {f.code for f in view.findings}
    logs = "none" if "no_logs" in codes else "stopped" if "logs_stopped" in codes else "arriving"
    return Exposed(
        key=view.record.id,
        name=view.record.name,
        kind=view.record.kind,
        internet_facing=view.record.internet_facing,
        known_exploited=tuple(view.record.known_exploited),
        controls=tuple(view.record.controls),
        owned="no_owner" not in codes,
        logs=logs,
    )


@router.get(
    "/elevations",
    summary="Requests for temporary privileged access",
    operation_id="list_elevations",
    response_model=ElevationPage,
    responses=_ERRORS,
)
def list_elevations(
    auth: Reader,
    session: DbSession,
    status: Annotated[ElevationStatus | None, Query()] = None,
    page: Page = 1,
    page_size: PageSize = 50,
) -> ElevationPage:
    now = datetime.now(UTC)
    found = ElevationRepository(session).search(
        now, status=status, offset=min((page - 1) * page_size, MAX_OFFSET), limit=page_size
    )
    name = _Names(session, auth)
    mine = _may_approve(session, auth, [record for record, _ in found.items], now)
    return ElevationPage(
        items=[
            _shown(name, record, status, now, record.id in mine) for record, status in found.items
        ],
        total=found.total,
        page=page,
        page_size=page_size,
        by_status=found.by_status,
    )


@router.post(
    "/elevations",
    status_code=201,
    summary="Ask for a privileged role for a limited time",
    operation_id="request_elevation",
    response_model=Elevation,
    responses=_MOVE,
)
def request_elevation(auth: Runner, session: DbSession, body: ElevationCreate) -> Elevation:
    with bulk_write_lock:
        made = ElevationService(session).request(
            identity_id=body.identity_id,
            role=body.role,
            scope=body.scope,
            reason=body.reason,
            minutes=body.duration_minutes,
            user_id=auth.user.id,
            email=auth.user.email,
            now=datetime.now(UTC),
        )
        session.commit()
    return _elevation(session, auth, made, datetime.now(UTC))


@router.post(
    "/elevations/{elevation_id}/approve",
    summary="Approve someone else's request",
    operation_id="approve_elevation",
    response_model=Elevation,
    responses=_MOVE,
)
def approve_elevation(auth: Approver, session: DbSession, elevation_id: str) -> Elevation:
    with bulk_write_lock:  # a role import may be about to store the very same role
        made = ElevationService(session).approve(
            elevation_id, user_id=auth.user.id, email=auth.user.email, now=datetime.now(UTC)
        )
        session.commit()
    return _elevation(session, auth, made, datetime.now(UTC))


@router.post(
    "/elevations/{elevation_id}/reject",
    summary="Reject a request",
    operation_id="reject_elevation",
    response_model=Elevation,
    responses=_MOVE,
)
def reject_elevation(
    auth: Approver, session: DbSession, elevation_id: str, body: Reason
) -> Elevation:
    with bulk_write_lock:
        made = ElevationService(session).reject(
            elevation_id, reason=body.reason, email=auth.user.email, now=datetime.now(UTC)
        )
        session.commit()
    return _elevation(session, auth, made, datetime.now(UTC))


@router.post(
    "/elevations/{elevation_id}/revoke",
    summary="End active access early",
    operation_id="revoke_elevation",
    response_model=Elevation,
    responses=_MOVE,
)
def revoke_elevation(
    auth: Approver, session: DbSession, elevation_id: str, body: Reason
) -> Elevation:
    with bulk_write_lock:
        made = ElevationService(session).revoke(
            elevation_id, reason=body.reason, now=datetime.now(UTC)
        )
        session.commit()
    return _elevation(session, auth, made, datetime.now(UTC))


@router.get(
    "/verifications",
    summary="Second-channel checks",
    operation_id="list_verifications",
    response_model=VerificationPage,
    responses=_ERRORS,
)
def list_verifications(
    auth: Reader,
    session: DbSession,
    status: Annotated[str | None, Query(max_length=16)] = None,
    page: Page = 1,
    page_size: PageSize = 50,
) -> VerificationPage:
    if status is not None and status not in VERIFICATION_STATUSES:
        raise InvalidRequestError(f"status must be one of: {', '.join(VERIFICATION_STATUSES)}")
    now = datetime.now(UTC)
    found = VerificationRepository(session).search(
        now,
        ACTIONS,
        status=status,
        offset=min((page - 1) * page_size, MAX_OFFSET),
        limit=page_size,
    )
    name = _Names(session, auth)
    known = IncidentRepository(session).known_accounts(
        (record.organization_id, record.subject) for record, _status in found.items
    )
    return VerificationPage(
        items=[_verification(name, record, now, known) for record, _status in found.items],
        total=found.total,
        page=page,
        page_size=page_size,
        by_status=found.by_status,
    )


@router.post(
    "/verifications",
    status_code=201,
    summary="Start a second-channel check",
    operation_id="create_verification",
    response_model=Verification,
    responses=_ERRORS,
)
def create_verification(
    request: Request, auth: Runner, session: DbSession, body: VerificationCreate
) -> Verification:
    now = datetime.now(UTC)
    made = VerificationService(session).create(
        organization_id=organization_for_insert(session),
        request_type=body.request_type,
        subject=body.subject,
        requested_via=body.requested_via,
        note=body.note,
        email=auth.user.email,
        minutes=request.app.state.settings.verification_minutes,
        now=now,
    )
    session.commit()
    return _verification(_Names(session, auth), made, now)


@router.post(
    "/verifications/{verification_id}/complete",
    summary="Record the result of the check",
    operation_id="complete_verification",
    response_model=Verification,
    responses=_MOVE,
)
def complete_verification(
    auth: Runner, session: DbSession, verification_id: str, body: VerificationComplete
) -> Verification:
    now = datetime.now(UTC)
    made = VerificationService(session).complete(
        verification_id,
        channel=body.channel,
        passed=body.passed,
        evidence=body.evidence,
        email=auth.user.email,
        now=now,
    )
    session.commit()
    return _verification(_Names(session, auth), made, now)


@router.post(
    "/verifications/{verification_id}/perform",
    summary="Do what was asked, once verified",
    operation_id="perform_verified_action",
    response_model=Verification,
    responses=_MOVE,
)
def perform_verified_action(
    request: Request, auth: Runner, session: DbSession, verification_id: str
) -> Verification:
    now = datetime.now(UTC)
    try:
        made = VerificationService(session).perform(
            verification_id, settings=request.app.state.settings, now=now
        )
    except ProtectedAccountError:
        session.commit()  # that somebody tried is worth keeping
        raise
    session.commit()
    return _verification(_Names(session, auth), made, now)


@router.get(
    "/exposure",
    summary="Infrastructure ranked by urgency",
    operation_id="rank_exposure",
    response_model=ExposureRanking,
    responses=_ERRORS,
)
def rank_exposure(
    request: Request,
    _: ExposureReader,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> ExposureRanking:
    found = infrastructure(session, kind=None, now=datetime.now(UTC)).items
    ranked = rank(found, _exposed)
    return ExposureRanking(
        items=[
            RankedAsset(
                rank=r.rank,
                score=r.score,
                reasons=[RankReason(text=why.text, points=why.points) for why in r.reasons],
                asset=_asset(r.asset),
            )
            for r in ranked[:limit]
        ],
        total=len(ranked),
    )
