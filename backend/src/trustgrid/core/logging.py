"""Structured JSON logging (FND-07).

One JSON object per line with level, UTC timestamp, event name and the current request ID.
Never log secrets, tokens, request bodies or query strings. Emails and IP addresses are masked
in everything that is written (FND-11).
"""

import logging
from typing import TextIO, cast

import structlog
from structlog.typing import EventDict, FilteringBoundLogger, WrappedLogger

from trustgrid.core.privacy import mask_text, mask_value
from trustgrid.core.request_context import request_id_var


def _add_request_id(_logger: WrappedLogger, _method: str, event_dict: EventDict) -> EventDict:
    request_id = request_id_var.get()
    if request_id:
        event_dict["request_id"] = request_id
    return event_dict


def _mask_personal_data(_logger: WrappedLogger, _method: str, event_dict: EventDict) -> EventDict:
    """Last step before output: mask emails and IP addresses everywhere (FND-11)."""
    masked: EventDict = mask_value(dict(event_dict))
    return masked


class AccessLogGuard(logging.Filter):
    """Keeps personal data out of the web server's own access log (uvicorn.access).

    Query strings are removed (a search box would otherwise write what was typed into the log)
    and anything that looks like an email or IP address is masked, including the client address.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(self._clean(arg) for arg in record.args)
        record.msg = self._clean(record.msg)
        return True

    @staticmethod
    def _clean(value: object) -> object:
        if not isinstance(value, str):
            return value
        if value.startswith("/") and "?" in value:
            value = value.split("?", 1)[0] + "?[query hidden]"
        return mask_text(value)


def install_access_log_guard() -> None:
    """Attach the guard to uvicorn's access logger (once)."""
    logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, AccessLogGuard) for f in logger.filters):
        logger.addFilter(AccessLogGuard())


def configure_logging(level: str = "INFO", stream: TextIO | None = None) -> None:
    """Configure logging. `stream` defaults to stdout; tests pass a StringIO."""
    install_access_log_guard()
    level_number = logging.getLevelNamesMapping().get(level.upper(), logging.INFO)
    structlog.configure(
        processors=[
            _add_request_id,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.format_exc_info,
            _mask_personal_data,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level_number),
        # With no stream, stdout is looked up on every write, so a replaced or closed
        # sys.stdout (tests, redirection) never leaves the logger pointing at a dead file.
        logger_factory=structlog.PrintLoggerFactory(file=stream),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str | None = None) -> FilteringBoundLogger:
    return cast(FilteringBoundLogger, structlog.get_logger(name))
