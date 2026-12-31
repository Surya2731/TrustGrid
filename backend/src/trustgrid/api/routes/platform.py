"""The coverage board, settings, exports and the guided demo (UI-09, UI-11, UI-12, UI-14).

The contract. Bodies are filled in by the feature's owner.
"""

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.downloads import EXPORTS, FileResponseOnce
from trustgrid.api.exports import Caller, refuse_unknown, rows_of
from trustgrid.api.locks import bulk_write_lock
from trustgrid.api.routes.detection import replay_scenario
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.schemas_platform import (
    DemoRun,
    DemoStart,
    DemoState,
    ExportKind,
    ProblemCoverageBoard,
    SettingItem,
    SettingsUpdate,
    SettingsView,
)
from trustgrid.audit.recorder import actor_of, record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.db.tenancy import scope_session
from trustgrid.guided import service as guided
from trustgrid.identity.snapshot_service import invalidate_organization_risk
from trustgrid.incidents.detection import rules_in_force
from trustgrid.reporting.csv_file import write_csv
from trustgrid.reporting.files import as_download
from trustgrid.reporting.problems import problem_board
from trustgrid.settings.service import Current, Shown, keeper_of

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "Not found"}}
_CHANGE = {**_ONE, 409: {"model": ErrorResponse, "description": "Not possible now"}}

router = APIRouter(tags=["platform"])
CoverageReader = Annotated[AuthContext, Depends(require_permission(Permission.COVERAGE_READ))]
SettingsManager = Annotated[AuthContext, Depends(require_permission(Permission.SETTINGS_MANAGE))]
Exporter = Annotated[AuthContext, Depends(require_permission(Permission.REPORTS_EXPORT))]
DemoRunner = Annotated[AuthContext, Depends(require_permission(Permission.DEMO_RUN))]


@router.get(
    "/coverage/problems",
    summary="The 17 problems of the report, with what is built and tested",
    operation_id="problem_coverage",
    response_model=ProblemCoverageBoard,
    responses=_ERRORS,
)
def problem_coverage(_: CoverageReader) -> ProblemCoverageBoard:
    return problem_board()


def _setting(now: Current) -> SettingItem:
    known = now.known
    return SettingItem(
        key=known.key,
        group=known.group,
        label=known.label,
        description=known.description,
        type=known.kind,
        unit=known.unit,
        value=now.value,
        default=now.default,
        minimum=known.minimum if known.is_number else None,
        maximum=now.maximum,
        changed=now.changed,
        updated_by=now.updated_by,
        updated_at=now.updated_at,
    )


def _settings(shown: Shown) -> SettingsView:
    return SettingsView(version=shown.version, items=[_setting(s) for s in shown.items])


@router.get(
    "/settings",
    summary="Thresholds and lists of names an administrator can change",
    operation_id="read_settings",
    response_model=SettingsView,
    responses=_ERRORS,
)
def read_settings(request: Request, _: SettingsManager, session: DbSession) -> SettingsView:
    return _settings(keeper_of(request.app).view(session))


@router.put(
    "/settings",
    summary="Change settings",
    description="Applies at once and to every organization. All or nothing; audited with the "
    "values before and after. Send the version you last read: if somebody saved a change since, "
    "the answer is a 409 with the code settings_changed and nothing is saved.",
    operation_id="update_settings",
    response_model=SettingsView,
    responses={
        **_ERRORS,
        409: {
            "model": ErrorResponse,
            "description": "Somebody else changed them (settings_changed)",
        },
    },
)
def update_settings(
    request: Request, auth: SettingsManager, session: DbSession, body: SettingsUpdate
) -> SettingsView:
    scope_session(session, None)  # it is about all of them, whichever one the console shows
    keeper = keeper_of(request.app)
    keeper.update(session, body.values, version=body.version)
    invalidate_organization_risk(session, None)
    session.commit()
    return _settings(keeper.view(session))


@router.get(
    "/exports/{kind}",
    summary="Download a list as CSV",
    description="The whole list that the filters leave, not one page. You need the permission to "
    "see that list as well. A filter that the list does not have is refused. The file is UTF-8 "
    "with a byte order mark, so that spreadsheets show every letter. Audited.",
    operation_id="export_csv",
    response_class=Response,
    responses={
        **_ERRORS,
        200: {"content": {"text/csv": {}}, "description": "The file"},
        503: {"model": ErrorResponse, "description": "Too many exports at once; see Retry-After"},
    },
)
def export_csv(
    request: Request,
    auth: Exporter,
    session: DbSession,
    kind: ExportKind,
    q: Annotated[str | None, Query(max_length=200)] = None,
    status: Annotated[str | None, Query(max_length=32)] = None,
    severity: Annotated[str | None, Query(max_length=16)] = None,
    source: Annotated[str | None, Query(max_length=64)] = None,
    identity_class: Annotated[
        str | None, Query(max_length=16, description="Identities, findings")
    ] = None,
    type: Annotated[
        str | None, Query(max_length=32, description="Kind of integration or of infrastructure")
    ] = None,
    assignee: Annotated[
        str | None, Query(max_length=36, description="Incidents: a user id, or none")
    ] = None,
    rule_id: Annotated[str | None, Query(max_length=40, description="Alerts")] = None,
    incident_id: Annotated[str | None, Query(max_length=36, description="Runs, alerts")] = None,
) -> Response:
    given = {
        "q": q, "status": status, "severity": severity, "source": source,
        "identity_class": identity_class, "type": type, "assignee": assignee, "rule_id": rule_id,
        "incident_id": incident_id,
    }  # fmt: skip
    refuse_unknown(request, given)
    with EXPORTS.take(auth):  # until the file is made, not until it is sent
        columns, rows = rows_of(kind, Caller(request, auth, session), given)
        file, count = write_csv(columns, rows)
        try:
            session.rollback()  # the snapshot is over: what was written since would refuse ours
            with bulk_write_lock:  # an import may be writing: wait for it instead of failing
                record(
                    session,
                    "list.exported",
                    target_type="export",
                    target_id=kind,
                    # An entry can never be deleted, and what was searched for may be a name.
                    after={"rows": count, "filters": sorted(n for n, v in given.items() if v)},
                )
                session.commit()
        except BaseException:
            file.close()
            raise
    return FileResponseOnce(
        file,
        media_type="text/csv",
        headers=as_download(f"trustgrid-{kind}-{datetime.now(UTC):%Y-%m-%d}.csv"),
    )


def _demo(now: guided.State) -> DemoState:
    return DemoState(
        available=now.reason is None,
        reason=now.reason,
        organization_id=now.organization_id,
        played=now.played,
    )


@router.get(
    "/demo",
    summary="Whether the guided demo can run, and what it has played",
    operation_id="demo_state",
    response_model=DemoState,
    responses=_ERRORS,
)
def demo_state(request: Request, _: DemoRunner, session: DbSession) -> DemoState:
    return _demo(guided.state(session, request.app.state.settings))


@router.post(
    "/demo/start",
    summary="Play a scenario in the demo's own organization",
    operation_id="start_demo",
    response_model=DemoRun,
    responses=_CHANGE,
)
def start_demo(request: Request, auth: DemoRunner, session: DbSession, body: DemoStart) -> DemoRun:
    state = request.app.state
    rules = rules_in_force(session, state.rule_store)
    session.rollback()  # nothing was written; it gives the connection back for the time it takes
    done = guided.start(
        state.session_factory,
        state.settings,
        body.scenario_id,
        rules,
        now=datetime.now(UTC),
        actor=actor_of(session),
    )
    return DemoRun(
        state=_demo(guided.state(session, state.settings)),
        organization_id=guided.ORGANIZATION_ID,
        incident_ids=done.incident_ids,
        replay=replay_scenario(request, auth, session, body.scenario_id),
    )


@router.post(
    "/demo/reset",
    summary="Remove everything the guided demo made",
    operation_id="reset_demo",
    response_model=DemoState,
    responses=_CHANGE,
)
def reset_demo(request: Request, auth: DemoRunner, session: DbSession) -> DemoState:
    state = request.app.state
    session.rollback()  # as above
    guided.reset(state.session_factory, state.settings, actor=actor_of(session))
    return _demo(guided.state(session, state.settings))
