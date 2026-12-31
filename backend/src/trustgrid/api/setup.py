"""One call that gives an app the standard error handling (FND-07)."""

from fastapi import FastAPI

from trustgrid.api.errors import register_exception_handlers
from trustgrid.api.middleware import RequestContextMiddleware


def install_error_handling(app: FastAPI) -> None:
    register_exception_handlers(app)
    app.add_middleware(RequestContextMiddleware)
