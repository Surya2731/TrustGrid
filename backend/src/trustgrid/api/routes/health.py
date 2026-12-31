"""Health check: confirms the API is up and the database answers."""

from fastapi import APIRouter, Request
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from trustgrid import __version__
from trustgrid.api.schemas import ErrorResponse, HealthResponse
from trustgrid.core.errors import DatabaseUnavailableError
from trustgrid.core.logging import get_logger

router = APIRouter(tags=["health"])
log = get_logger("trustgrid.health")


@router.get(
    "/health",
    summary="Service health",
    operation_id="get_health",
    response_model=HealthResponse,
    responses={503: {"model": ErrorResponse, "description": "Database unavailable"}},
)
def get_health(request: Request) -> HealthResponse:
    session = request.app.state.session_factory()
    try:
        session.execute(text("SELECT 1"))
    except SQLAlchemyError as error:
        # Log only the error type: driver messages can contain hostnames or credentials.
        log.warning("health_database_check_failed", error_type=type(error).__name__)
        raise DatabaseUnavailableError("The database is not available") from None
    finally:
        session.close()
    return HealthResponse(
        status="ok",
        version=__version__,
        environment=request.app.state.settings.env,
        database="ok",
        data_mode="real" if request.app.state.settings.real_data_mode else "demo",
    )
