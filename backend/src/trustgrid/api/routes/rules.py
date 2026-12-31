"""Detection rules: see them, check one, turn one on or off, tune it, try it (TEL-05).

The rules are YAML files (see `detect.store`). This API never edits a file: an admin's choices are
kept apart, and `GET /rules/{id}/alerts` shows what a rule would raise on the events already
held, so a change can be judged before anyone relies on it.
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, Query, Request

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import (
    AlertOut,
    ErrorResponse,
    RuleAlerts,
    RuleFileProblemOut,
    RuleList,
    RuleOut,
    RulePatch,
    RuleProblemOut,
    RuleSummaryOut,
    RuleValidateRequest,
    RuleValidateResponse,
)
from trustgrid.audit.recorder import record
from trustgrid.auth.permissions import Permission
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.repositories import RuleSettingRepository
from trustgrid.detect.loader import RuleError, load_rule_text
from trustgrid.detect.reference import lists_by_organization
from trustgrid.detect.service import OrgAlert, RuleView, run_rules, views
from trustgrid.detect.settings import SettingError, apply_params, current_values
from trustgrid.detect.store import RuleStore
from trustgrid.incidents.exfil import COMPOSITE

router = APIRouter(prefix="/rules", tags=["rules"])
Reader = Annotated[AuthContext, Depends(require_permission(Permission.RULES_READ))]
Manager = Annotated[AuthContext, Depends(require_permission(Permission.RULES_MANAGE))]
_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Not allowed for your role"},
}
MAX_PERIOD = timedelta(days=90)


def _store(request: Request) -> RuleStore:
    return cast(RuleStore, request.app.state.rule_store)


def _problems(errors: tuple[RuleError, ...] | list[RuleError]) -> list[RuleProblemOut]:
    return [RuleProblemOut(line=e.line, path=e.path, message=e.message) for e in errors]


def _out(view: RuleView) -> RuleOut:
    rule, state = view.entry.rule, view.state
    return RuleOut(
        id=rule.id,
        name=rule.name,
        description=rule.description,
        technique=rule.technique,
        detection_id=rule.detection_id,
        severity=rule.severity.value,
        type=rule.type,
        enabled=state.enabled,
        default_enabled=state.default_enabled,
        source=view.entry.source,
        file=view.entry.file,
        version=view.entry.version,
        params=current_values(state.rule),
        defaults=current_values(rule),
        tuned=bool(state.overridden),
        problem=state.problem,
    )


def _composite(session: DbSession) -> RuleOut:
    """DR-029 looks at whole incidents, so there is no file for it; it can only be on or off."""
    enabled = RuleSettingRepository(session).all().get(COMPOSITE.id, (None, None))[0]
    return RuleOut(
        id=COMPOSITE.id,
        name=COMPOSITE.name,
        description=COMPOSITE.description,
        technique=COMPOSITE.technique,
        detection_id=COMPOSITE.id,
        severity=COMPOSITE.severity,
        type="composite",
        enabled=True if enabled is None else enabled,
        default_enabled=True,
        source="builtin",
        file="",
        version=COMPOSITE.version,
        params={},
        defaults={},
        tuned=enabled is not None,
        problem=None,
    )


def _switch_composite(session: DbSession, auth: AuthContext, body: RulePatch) -> RuleOut:
    if body.params:
        raise InvalidRequestError("This rule has nothing to tune; it can only be on or off")
    before = _composite(session)
    enabled = None if body.reset else (body.enabled if body.enabled is not None else before.enabled)
    RuleSettingRepository(session).save(
        COMPOSITE.id, enabled=enabled, params=None, user_id=auth.user.id
    )
    session.flush()
    after = _composite(session)
    record(
        session,
        "rule.updated",
        target_type="rule",
        target_id=COMPOSITE.id,
        before={"enabled": before.enabled, "params": {}},
        after={"enabled": after.enabled, "params": {}},
    )
    session.commit()
    return after


def alert_out(item: OrgAlert) -> AlertOut:
    a = item.alert
    return AlertOut(
        rule_id=a.rule_id,
        rule_name=a.rule_name,
        rule_version=item.rule_version,
        organization_id=item.organization_id,
        severity=a.severity,
        technique=a.technique,
        entity=a.entity,
        fired_at=a.fired_at,
        first_seen=a.first_seen,
        last_seen=a.last_seen,
        count=a.count,
        event_ids=list(a.event_ids),
        message=a.message,
        evidence=a.evidence,
    )


def _find(request: Request, session: DbSession, rule_id: str) -> RuleView:
    entries, _ = _store(request).current()
    found = [v for v in views(session, entries) if v.entry.rule.id == rule_id]
    if not found:
        raise NotFoundError("No rule with this id")
    return found[0]


@router.get(
    "",
    summary="List the detection rules",
    description="Every rule with whether it is on, what an admin has tuned, and any file that "
    "could not be read (with the line to fix). Edited rule files are picked up on the next call.",
    operation_id="list_rules",
    response_model=RuleList,
    responses=_ERRORS,
)
def list_rules(request: Request, _: Reader, session: DbSession) -> RuleList:
    entries, problems = _store(request).current()
    return RuleList(
        items=sorted(
            [*(_out(v) for v in views(session, entries)), _composite(session)], key=lambda r: r.id
        ),
        problems=[
            RuleFileProblemOut(
                file=p.file,
                source=p.source,
                errors=_problems(p.errors),
                still_using_previous=p.still_using_previous,
            )
            for p in problems
        ],
    )


@router.post(
    "/validate",
    summary="Check a rule without saving it",
    description="Reads the YAML and says whether it is a valid rule; if not, which line is wrong. "
    "Nothing is stored and no file is written.",
    operation_id="validate_rule",
    response_model=RuleValidateResponse,
    responses=_ERRORS,
)
def validate_rule(body: RuleValidateRequest, _: Manager) -> RuleValidateResponse:
    result = load_rule_text(body.yaml)
    if result.loaded is None:
        return RuleValidateResponse(valid=False, errors=_problems(result.errors))
    rule = result.loaded.rule
    return RuleValidateResponse(
        valid=True,
        errors=[],
        rule=RuleSummaryOut(
            id=rule.id,
            name=rule.name,
            type=rule.type,
            severity=rule.severity.value,
            technique=rule.technique,
        ),
    )


@router.get(
    "/{rule_id}/alerts",
    summary="What a rule raises on the events held",
    description=(
        "Runs one rule over the events in the period (the last 7 days by default) and returns "
        "its alerts: one per episode, not one per event. A rule that is off raises none. "
        "Nothing is stored. With an `X-Organization` header only that organization's events are "
        "read."
    ),
    operation_id="rule_alerts",
    response_model=RuleAlerts,
    responses={**_ERRORS, 404: {"model": ErrorResponse, "description": "No such rule"}},
)
def rule_alerts(
    request: Request,
    _: Reader,
    session: DbSession,
    rule_id: str,
    since: Annotated[datetime | None, Query(description="Default: 7 days before `until`")] = None,
    until: Annotated[datetime | None, Query(description="Default: now")] = None,
) -> RuleAlerts:
    if rule_id == COMPOSITE.id:
        raise InvalidRequestError(
            "This rule looks at whole incidents, not at events: see the incidents it was raised in"
        )
    view = _find(request, session, rule_id)
    end = _utc(until) or datetime.now(UTC)
    start = _utc(since) or end - timedelta(days=7)
    if start >= end:
        raise InvalidRequestError("`since` must be before `until`")
    if end - start > MAX_PERIOD:
        raise InvalidRequestError("The period can be at most 90 days")
    if not view.state.enabled:
        return RuleAlerts(
            rule_id=rule_id, enabled=False, since=start, until=end, scanned_events=0,
            truncated=False, alerts=[],
        )  # fmt: skip
    result = run_rules(
        session,
        [(view.state.rule, view.entry.version)],
        start,
        end,
        request.app.state.settings.detect_max_events,
        lists=lists_by_organization(session, request.app.state.settings, end),
    )
    shown = IncidentRepository(session).for_reader(a.alert for a in result.alerts)
    return RuleAlerts(
        rule_id=rule_id,
        enabled=True,
        since=start,
        until=end,
        scanned_events=result.scanned,
        truncated=result.truncated,
        alerts=[
            alert_out(replace(a, alert=alert))
            for a, alert in zip(result.alerts, shown, strict=True)
        ],
    )


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


@router.patch(
    "/{rule_id}",
    summary="Turn a rule on or off, or tune it",
    description=(
        "`enabled` switches it; `params` changes numbers (threshold, window, sigma, min_count, "
        "history, bucket, whichever the rule has), checked by the same rules as a file. `reset` "
        "removes every change. The rule file is not edited. Recorded in the audit log."
    ),
    operation_id="update_rule",
    response_model=RuleOut,
    responses={
        **_ERRORS,
        404: {"model": ErrorResponse, "description": "No such rule"},
        422: {"model": ErrorResponse, "description": "A value the rule does not allow"},
    },
)
def update_rule(
    request: Request, auth: Manager, session: DbSession, rule_id: str, body: RulePatch
) -> RuleOut:
    if body.reset and (body.enabled is not None or body.params):
        raise InvalidRequestError("`reset` cannot be combined with other changes")
    if rule_id == COMPOSITE.id:
        return _switch_composite(session, auth, body)
    view = _find(request, session, rule_id)
    repository = RuleSettingRepository(session)
    before_enabled, before_params = repository.all().get(rule_id, (None, None))
    enabled = None if body.reset else (before_enabled if body.enabled is None else body.enabled)
    params = (
        None
        if body.reset
        else ({**(before_params or {}), **body.params} if body.params else before_params)
    )
    if params:
        try:
            apply_params(view.entry.rule, params)
        except SettingError as error:
            raise InvalidRequestError(str(error)) from None
    repository.save(rule_id, enabled=enabled, params=params, user_id=auth.user.id)
    record(
        session,
        "rule.updated",
        target_type="rule",
        target_id=rule_id,
        before={"enabled": view.state.enabled, "params": before_params or {}},
        after={
            "enabled": view.entry.rule.enabled if enabled is None else enabled,
            "params": params or {},
        },
    )
    session.commit()
    return _out(_find(request, session, rule_id))
