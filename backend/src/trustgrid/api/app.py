"""The application factory (PLT-01).

All routes live under /api/v1. The OpenAPI document is at /openapi.json and interactive docs at
/docs, both switched off when TRUSTGRID_ENV=prod. Configuration is validated at creation time, so
a bad setting stops the app from starting.
"""

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.routing import iter_route_contexts
from sqlalchemy.orm import Session

from trustgrid import __version__
from trustgrid.api.bodylimit import BodyLimitMiddleware
from trustgrid.api.headers import SecurityHeadersMiddleware
from trustgrid.api.ratelimit import RateLimitMiddleware
from trustgrid.api.routes import (
    alerts,
    api_keys,
    audit,
    audit_exports,
    auth,
    backups,
    collectors,
    correlation,
    datasets,
    detection,
    events,
    exposure,
    health,
    identities,
    imports,
    incidents,
    integrations,
    jobs,
    keys,
    live,
    log_push,
    monitoring,
    organizations,
    orphans,
    passkeys,
    paths,
    platform,
    raw_logs,
    reports,
    response,
    reuse,
    risk,
    rules,
    saml_scim,
    shared,
    sso,
    supply,
    timeline,
    trust,
    users,
)
from trustgrid.api.schemas import ErrorResponse
from trustgrid.api.security import assert_all_routes_have_access_rule, assert_all_routes_protected
from trustgrid.api.setup import install_error_handling
from trustgrid.audit.coverage import assert_all_changes_audited
from trustgrid.auth.published import refuse_published_password
from trustgrid.collect.engine import CollectorEngine, Repeat, Scheduler
from trustgrid.collect.pack import packs
from trustgrid.core.config import Settings, get_settings
from trustgrid.core.logging import configure_logging, get_logger
from trustgrid.db.clickhouse import ClickHouseEventStore
from trustgrid.db.scrub import scrub_again
from trustgrid.db.session import create_db_engine, make_session_factory, redact_db_url
from trustgrid.detect.store import RuleStore
from trustgrid.elevation.expirer import expire_elevations
from trustgrid.monitoring.metrics import MetricsMiddleware, MetricsRegistry
from trustgrid.monitoring.tracing import SpanRecorder
from trustgrid.response.worker import ResponseRuntime
from trustgrid.settings.service import SettingsKeeper
from trustgrid.storage.raw_logs import RawLogArchiveService
from trustgrid.worker.queue import RedpandaRestQueue

API_PREFIX = "/api/v1"
log = get_logger("trustgrid.app")


def create_app(
    settings: Settings | None = None,
    *,
    session_factory: Callable[[], Session] | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging("DEBUG" if settings.debug else "INFO")
    engine = create_db_engine(settings.db_url)

    def end_access() -> int:
        """Take away temporary access whose time is up (IDN-14)."""
        with app.state.session_factory() as session:
            return expire_elevations(session, datetime.now(UTC))

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        log.info("app_started", environment=settings.env, database=redact_db_url(settings.db_url))
        # In production: stops the start while an account has the password of the published demo.
        refuse_published_password(app.state.session_factory, settings)
        # Accounts protected in the app must be in force before a playbook can run.
        app.state.settings_keeper.start(app.state.session_factory)
        # Then this: it closes the runs a stopped server left, before an automatic one can start.
        app.state.response.start()
        repeats: list[Repeat] = []
        if engine.url.database not in (None, "", ":memory:"):  # that has one connection for all
            # On its own: access must end when no collector runs, and must not wait for a slow one.
            work = [
                ("elevation_expiry_failed", end_access),
                # Deleted values that somebody's open read kept in the database's log (FND-11).
                ("database_scrub_failed", lambda: scrub_again(engine)),
            ]
            repeats.append(Repeat("elevations", min(settings.collect_poll_seconds, 30), work))
        if settings.collect_scheduler and settings.worker_mode == "inline":
            repeats.append(Scheduler(app.state.collectors, settings.collect_poll_seconds))
        for repeat in repeats:
            repeat.start()
        yield
        app.state.response.stop()
        app.state.settings_keeper.stop()
        for repeat in repeats:
            repeat.stop()
        engine.dispose()
        log.info("app_stopped")

    docs_enabled = settings.env != "prod"
    app = FastAPI(
        title="TRUSTGRID",
        version=__version__,
        description="Find and reduce excess trust, correlate signals, contain safely.",
        lifespan=lifespan,
        openapi_url="/openapi.json" if docs_enabled else None,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
    )
    app.state.settings = settings
    # Now, before anything changes them: it remembers what the environment said.
    app.state.settings_keeper = SettingsKeeper(settings)
    app.state.engine = engine
    app.state.session_factory = session_factory or make_session_factory(engine)
    packs()  # a broken pack stops the app here, not a customer later
    app.state.collectors = CollectorEngine(settings, app.state.session_factory)
    app.state.response = ResponseRuntime(
        settings, app.state.session_factory, keeper=app.state.settings_keeper
    )
    app.state.rule_store = RuleStore(
        Path(__file__).resolve().parent.parent / "detect" / "builtin",
        settings.rules_dir or settings.data_dir / "rules",
    )
    app.state.metrics = MetricsRegistry()
    app.state.tracer = SpanRecorder(settings)
    app.state.raw_log_store = RawLogArchiveService(settings)
    app.state.clickhouse_store = (
        ClickHouseEventStore(settings) if settings.event_store == "clickhouse" else None
    )
    app.state.stream_queue = (
        RedpandaRestQueue(settings) if settings.queue_backend == "kafka" else None
    )

    app.add_middleware(BodyLimitMiddleware)  # first: inside everything
    app.add_middleware(
        MetricsMiddleware,
        registry=app.state.metrics,
        tracer=app.state.tracer,
    )
    # Before CORS, so inside it: the web app can then read the refusal.
    app.add_middleware(RateLimitMiddleware, per_second=settings.requests_per_second)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-Organization"],
        expose_headers=["X-Request-ID", "Content-Disposition", "Retry-After"],
        allow_credentials=False,
    )
    install_error_handling(app)
    app.add_middleware(SecurityHeadersMiddleware, docs=docs_enabled)  # last: around everything

    # Attach the pre-resolved static API routes once built by _v1() (avoids re-compiling 216
    # route contexts per app instance in FastAPI 0.163 while preserving per-app state & OpenAPI).
    app.router.routes.extend(_v1().routes)
    return app


@cache
def _v1() -> APIRouter:
    """Every endpoint. It holds no settings and no state, so one is enough for the process."""
    v1 = APIRouter(
        prefix=API_PREFIX,
        responses={
            422: {"model": ErrorResponse, "description": "Validation error"},
            500: {"model": ErrorResponse, "description": "Unexpected error"},
        },
    )
    v1.include_router(health.router)
    v1.include_router(monitoring.router)
    v1.include_router(auth.router)
    v1.include_router(passkeys.router)
    v1.include_router(saml_scim.saml_router)
    v1.include_router(saml_scim.scim_router)
    v1.include_router(sso.router)
    v1.include_router(platform.router)
    v1.include_router(live.router)
    v1.include_router(reports.router)
    v1.include_router(audit_exports.router)
    v1.include_router(audit.router)
    v1.include_router(events.router)
    v1.include_router(log_push.router)
    v1.include_router(raw_logs.router)
    v1.include_router(jobs.router)
    v1.include_router(keys.router)
    v1.include_router(api_keys.router)
    v1.include_router(backups.router)
    v1.include_router(collectors.router)
    v1.include_router(collectors.pack_router)
    v1.include_router(collectors.source_router)
    v1.include_router(rules.router)
    v1.include_router(timeline.router)
    v1.include_router(alerts.router)
    v1.include_router(incidents.router)
    v1.include_router(exposure.router)
    v1.include_router(response.router)
    v1.include_router(detection.coverage_router)
    v1.include_router(detection.scenario_router)
    v1.include_router(detection.lists_router)
    v1.include_router(supply.router)
    v1.include_router(supply.trust_router)
    v1.include_router(users.router)
    v1.include_router(imports.router)
    v1.include_router(risk.router)  # before identities: its fixed paths come first
    v1.include_router(shared.router)
    v1.include_router(orphans.router)
    v1.include_router(reuse.router)
    v1.include_router(correlation.router)
    v1.include_router(paths.router)
    v1.include_router(integrations.router)
    v1.include_router(trust.router)
    v1.include_router(paths.graph_router)
    v1.include_router(orphans.roster_router)
    v1.include_router(identities.router)
    v1.include_router(datasets.router)
    v1.include_router(organizations.router)
    v1.include_router(saml_scim.org_router)
    # Checked and resolved once when the process builds its routes: resolving every route context
    # is slow, and reusing the warmed wrapper avoids re-materializing all routes per app instance.
    checked = APIRouter()
    checked.include_router(v1)
    routes = list(iter_route_contexts(checked.routes))
    assert_all_routes_protected(routes)
    assert_all_routes_have_access_rule(routes)
    assert_all_changes_audited(routes)
    return checked
