"""Detection coverage, scenario replay and reference lists (TEL-06, TEL-07, PLT-04)."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.schemas_detection import (
    AttackCoverage,
    AttackTechnique,
    CoverageRule,
    ListName,
    ReferenceEntry,
    ReferenceEntryCreate,
    ReferenceList,
    ReferenceLists,
    ReplayAlert,
    ReplayResult,
    ScenarioInfo,
    ScenarioList,
    ScenarioPlay,
    SurfaceCoverage,
    SurfaceReport,
)
from trustgrid.audit.recorder import actor_of
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import ConflictError, NotFoundError
from trustgrid.datagen.generator import run_script
from trustgrid.datagen.scenarios import CATALOG
from trustgrid.db.exposure_repository import PERSON_REGISTERED
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.models import ReferenceEntryRecord
from trustgrid.db.reference_repository import ReferenceRepository
from trustgrid.db.tenancy import current_organization
from trustgrid.detect.list_service import add_entry, remove_entry
from trustgrid.detect.lists import LISTS
from trustgrid.detect.service import views
from trustgrid.incidents.attack import RuleState, matrix
from trustgrid.incidents.detection import rules_in_force
from trustgrid.incidents.privacy import hides_people, without_people
from trustgrid.incidents.surfaces import report
from trustgrid.ingest.normalize import FUTURE_TOLERANCE
from trustgrid.scenarios.play import play
from trustgrid.scenarios.replay import describe_all, replay

coverage_router = APIRouter(prefix="/coverage", tags=["coverage"])
scenario_router = APIRouter(prefix="/scenarios", tags=["scenarios"])
lists_router = APIRouter(prefix="/reference-lists", tags=["reference lists"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.RULES_READ))]
IncidentReader = Annotated[AuthContext, Depends(require_permission(Permission.INCIDENTS_READ))]
Player = Annotated[AuthContext, Depends(require_permission(Permission.EVENTS_WRITE))]
ListManager = Annotated[AuthContext, Depends(require_permission(Permission.LISTS_MANAGE))]
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
_ONE = {**_ERRORS, 404: {"model": ErrorResponse, "description": "Not found"}}
MOST_ALERTS = 200  # of one replay
COVERAGE = timedelta(days=30)  # logs older than this say nothing about what we see now


@coverage_router.get(
    "/attack",
    summary="ATT&CK techniques the rules cover",
    operation_id="attack_coverage",
    response_model=AttackCoverage,
    responses=_ERRORS,
)
def attack_coverage(request: Request, _: IncidentReader, session: DbSession) -> AttackCoverage:
    entries, _problems = request.app.state.rule_store.current()
    now = datetime.now(UTC)
    since = now - COVERAGE
    repository = IncidentRepository(session)
    found = matrix(
        [RuleState(v.state.rule, v.state.enabled, v.entry.source == "builtin")
         for v in views(session, entries)],
        {log.source_type for log in repository.logs_since(since, now + FUTURE_TOLERANCE)},
        [(technique, n) for _, technique, n in repository.alerts_by_technique(since)],
    )  # fmt: skip
    return AttackCoverage(
        techniques=[
            AttackTechnique(
                id=t.id,
                name=t.name,
                tactic=t.tactic,
                top=t.top,
                rules=[
                    CoverageRule(
                        id=s.rule.id,
                        name=s.rule.name,
                        severity=s.rule.severity.value,
                        enabled=s.enabled,
                    )
                    for s in t.rules
                ],
                status=t.status,
                missing_sources=t.missing_sources,
                alerts_30d=t.alerts_30d,
            )
            for t in found.techniques
        ],
        covered=found.count(covered=True),
        total=found.count(),
        top_covered=found.count(top=True, covered=True),
        top_total=found.count(top=True),
        rules_without_technique=found.rules_without_technique,
    )


@coverage_router.get(
    "/surfaces",
    summary="Attack surfaces with and without logs",
    operation_id="surface_coverage",
    response_model=SurfaceReport,
    responses=_ERRORS,
)
def surface_coverage(request: Request, _: IncidentReader, session: DbSession) -> SurfaceReport:
    now = datetime.now(UTC)
    since = now - COVERAGE
    repository = IncidentRepository(session)
    found = report(
        repository.logs_since(since, now + FUTURE_TOLERANCE),
        [rule for rule, _ in rules_in_force(session, request.app.state.rule_store)],
        repository.incident_surfaces(since),
    )
    return SurfaceReport(
        surfaces=[SurfaceCoverage.model_validate(s, from_attributes=True) for s in found.surfaces],
        covered=found.covered,
        total=len(found.surfaces),
        score=found.score,
        blind_spots=found.blind_spots,
    )


@scenario_router.get(
    "",
    summary="Attack scenarios the rules are tested with",
    operation_id="list_scenarios",
    response_model=ScenarioList,
    responses=_ERRORS,
)
def list_scenarios(_: Reader) -> ScenarioList:
    return ScenarioList(
        items=[
            ScenarioInfo(
                id=found.id,
                name=found.card.name,
                narrative=found.card.narrative,
                expected_rules=list(found.expected),
                expected_outcome=found.card.outcome,
                surfaces=list(found.surfaces),
                benign=found.card.benign,
            )
            for found in describe_all()
        ]
    )


@scenario_router.post(
    "/{scenario_id}/replay",
    summary="Replay a scenario in memory and score the rules",
    operation_id="replay_scenario",
    response_model=ReplayResult,
    responses=_ONE,
)
def replay_scenario(
    request: Request, _: Reader, session: DbSession, scenario_id: str
) -> ReplayResult:
    if scenario_id not in CATALOG:
        raise NotFoundError("No such scenario")
    state = request.app.state
    done = replay(scenario_id, rules_in_force(session, state.rule_store), settings=state.settings)
    score = done.score
    alerts = done.alerts[:MOST_ALERTS]
    shown = [a.alert for a in alerts]
    if hides_people(session):
        script = run_script(scenario_id)
        events = [*script.attack_events, *script.benign_events]
        people = {
            e.id: e.target.id if e.target else None for e in events if e.action == PERSON_REGISTERED
        }
        shown = without_people(shown, people)
    return ReplayResult(
        scenario_id=scenario_id,
        events=done.events,
        passed=done.passed,
        expected_rules=list(score.expected),
        fired_rules=list(score.fired),
        missed_rules=list(score.missed),
        unexpected_rules=list(score.unexpected),
        true_positives=score.true_positives,
        false_positives=score.false_positives,
        false_negatives=score.false_negatives,
        precision=score.precision,
        recall=score.recall,
        alerts=[
            ReplayAlert(
                rule_id=alert.rule_id,
                rule_name=alert.rule_name,
                severity=alert.severity,
                entity=alert.entity,
                minutes=a.minutes,
                message=alert.message,
                expected=a.true and a.detection in score.expected,
            )
            for a, alert in zip(alerts, shown, strict=True)
        ],
    )


@scenario_router.post(
    "/{scenario_id}/play",
    summary="Play a scenario into an organization as synthetic events",
    operation_id="play_scenario",
    response_model=ScenarioPlay,
    responses={
        **_ONE,
        409: {
            "model": ErrorResponse,
            "description": "Real-data mode is on",
        },
    },
)
def play_scenario(
    request: Request, _: Player, session: DbSession, scenario_id: str
) -> ScenarioPlay:
    organization_id = current_organization(session)
    if organization_id is None:  # there is none at all; with several, deps.py asks which one
        raise ConflictError("There is no organization to play it in")
    state = request.app.state
    done = play(
        state.session_factory,
        state.settings,
        organization_id,
        scenario_id,
        rules_in_force(session, state.rule_store),
        now=datetime.now(UTC),
        actor=actor_of(session),
    )
    return ScenarioPlay(
        scenario_id=scenario_id,
        events=done.events,
        new_alerts=done.new_alerts,
        incident_ids=done.incident_ids,
    )


def _entry(row: ReferenceEntryRecord) -> ReferenceEntry:
    return ReferenceEntry(
        id=row.id,
        organization_id=row.organization_id,
        list_name=cast(ListName, row.list_name),
        value=row.value,
        scope=row.scope,
        starts_at=row.starts_at,
        ends_at=row.ends_at,
        note=row.note,
        created_by=row.created_by,
        created_at=row.created_at,
        synthetic=row.synthetic,
    )


@lists_router.get(
    "",
    summary="What the rules compare against",
    operation_id="list_reference_lists",
    response_model=ReferenceLists,
    responses=_ERRORS,
)
def list_reference_lists(_: Reader, session: DbSession) -> ReferenceLists:
    found: dict[str, list[ReferenceEntry]] = {name: [] for name in LISTS}
    for row in ReferenceRepository(session).all():
        if row.list_name in found:
            found[row.list_name].append(_entry(row))
    return ReferenceLists(
        items=[
            ReferenceList(
                name=cast(ListName, name),
                label=info.label,
                description=info.description,
                built_in=list(info.built_in),
                entries=found[name],
            )
            for name, info in LISTS.items()
        ]
    )


@lists_router.post(
    "/{name}/entries",
    status_code=201,
    summary="Add an entry",
    operation_id="add_reference_entry",
    response_model=ReferenceEntry,
    responses={**_ERRORS, 409: {"model": ErrorResponse, "description": "Already on the list"}},
)
def add_reference_entry(
    auth: ListManager, session: DbSession, name: ListName, body: ReferenceEntryCreate
) -> ReferenceEntry:
    row = add_entry(
        session,
        name,
        body.value,
        scope=body.scope,
        starts_at=body.starts_at,
        ends_at=body.ends_at,
        note=body.note,
        created_by=auth.user.email,
    )
    added = _entry(row)
    session.commit()
    return added


@lists_router.delete(
    "/{name}/entries/{entry_id}",
    status_code=204,
    summary="Remove an entry",
    operation_id="remove_reference_entry",
    responses=_ONE,
)
def remove_reference_entry(
    auth: ListManager, session: DbSession, name: ListName, entry_id: str
) -> None:
    remove_entry(session, name, entry_id)
    session.commit()
