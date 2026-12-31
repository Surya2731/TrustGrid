"""The outbound-call guard (FND-11).

TRUSTGRID makes no outbound network calls by default. Any future feature that must reach the
internet (a threat feed, a SaaS API, a webhook) calls `require_external_calls` first, so a
default installation, and any real-data installation, stays offline.
"""

from trustgrid.core.config import Settings
from trustgrid.core.errors import ExternalCallsDisabledError


def require_external_calls(settings: Settings, purpose: str) -> None:
    """Raise unless the owner has switched outbound calls on (TRUSTGRID_ALLOW_EXTERNAL_CALLS)."""
    if not settings.allow_external_calls:
        raise ExternalCallsDisabledError(purpose)
