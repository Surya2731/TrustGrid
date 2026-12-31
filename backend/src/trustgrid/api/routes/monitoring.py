"""Monitoring endpoints: Prometheus /metrics and self-health alerting (PLT-12)."""

import hmac
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from trustgrid.api.deps import DbSession, require_permission
from trustgrid.api.schemas import ErrorResponse, HealthAlertOut, MonitoringAlertsResponse
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.auth.policy import extract_client_ip
from trustgrid.auth.service import AuthContext, AuthService
from trustgrid.core.errors import ForbiddenError, UnauthorizedError
from trustgrid.monitoring.health import evaluate_health_alerts
from trustgrid.monitoring.metrics import PROMETHEUS_CONTENT_TYPE

router = APIRouter(tags=["monitoring"])
Manager = Annotated[AuthContext, Depends(require_permission(Permission.SETTINGS_MANAGE))]
_bearer = HTTPBearer(auto_error=False)

_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Administrator role required"},
}


@router.get(
    "/metrics",
    summary="Prometheus metrics exposition (text format v0.0.4)",
    description=(
        "Protected by either an administrator JWT (settings:manage) or a dedicated "
        "TRUSTGRID_METRICS_TOKEN bearer token for Prometheus scrapers."
    ),
    operation_id="prometheus_metrics",
    responses=_ERRORS,
)
def prometheus_metrics(
    request: Request,
    session: DbSession,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)] = None,
) -> Response:
    if credentials is None or not credentials.credentials:
        raise UnauthorizedError
    settings = request.app.state.settings
    token = credentials.credentials
    configured = settings.metrics_token.get_secret_value() if settings.metrics_token else None
    if configured is None or not hmac.compare_digest(token, configured):
        auth = AuthService(session, settings).authenticate(
            token, client_ip=extract_client_ip(request)
        )
        if Permission.SETTINGS_MANAGE not in permissions_of(auth.user.role):
            raise ForbiddenError

    text_body = request.app.state.metrics.render_prometheus(session, settings)
    return Response(
        content=text_body,
        media_type=PROMETHEUS_CONTENT_TYPE,
        headers={"Cache-Control": "no-store"},
    )


@router.get(
    "/monitoring/alerts",
    summary="Evaluate built-in self-health operational alerts",
    operation_id="get_monitoring_alerts",
    response_model=MonitoringAlertsResponse,
    responses=_ERRORS,
)
def get_monitoring_alerts(
    request: Request, _auth: Manager, session: DbSession
) -> MonitoringAlertsResponse:
    now = datetime.now(UTC)
    overall, alerts, live = evaluate_health_alerts(session, request.app.state.settings, now=now)
    return MonitoringAlertsResponse(
        status=overall,
        checked_at=now,
        db_up=live.db_up,
        collectors_failing=live.collectors_failing,
        last_backup_age_seconds=live.last_backup_age_seconds,
        last_backup_restore_ok=live.last_backup_restore_ok,
        alerts=[
            HealthAlertOut(
                code=a.code,
                severity=a.severity,
                title=a.title,
                detail=a.detail,
                value=a.value,
                threshold=a.threshold,
            )
            for a in alerts
        ],
    )
