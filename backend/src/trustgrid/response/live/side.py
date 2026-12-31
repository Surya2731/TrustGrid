"""The way to the real systems: the switches, the stored connections, and a line to one of them.

`allowed` is what every request passes first, also those that only read. It looks at the settings
and at the connection as they are stored at that moment, so switching either off, or removing the
connection, stops a run between two requests.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy.orm import Session

from trustgrid.auth.secret_box import box_for_session
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError
from trustgrid.db.live_repository import LiveRepository
from trustgrid.db.models import LiveConnectionRecord
from trustgrid.response.live.aws import Aws
from trustgrid.response.live.entra import Entra
from trustgrid.response.live.errors import LiveError
from trustgrid.response.live.http import Line, Send, no_network, send
from trustgrid.response.live.okta import Okta
from trustgrid.response.live.systems import System
from trustgrid.response.stop import Brake

SYSTEMS: dict[str, type[System]] = {s.kind: s for s in (Entra, Okta, Aws)}
STAND_INS_ONLY = (
    "This was tested against stand-ins of Entra ID, Okta and AWS only, never against a real "
    "tenant: try it on a test tenant first"
)
_FLAGS = (
    ("enable_live_actions", "TRUSTGRID_ENABLE_LIVE_ACTIONS"),
    ("allow_external_calls", "TRUSTGRID_ALLOW_EXTERNAL_CALLS"),
)


def how_to_enable(settings: Settings) -> str | None:
    """Which settings are missing, in words. None: none is."""
    if settings.real_data_mode:
        return (
            "Actions on real systems are not possible in real-data mode, in which nothing leaves "
            "this machine"
        )
    missing = [f"{name}=true" for field, name in _FLAGS if getattr(settings, field) is not True]
    if not missing:
        return None
    return (
        f"Actions on real systems are switched off. To allow them, set {' and '.join(missing)} "
        "and start TRUSTGRID again. Then connect a system under Live connections, check it and "
        f"switch it on. {STAND_INS_ONLY}"
    )


def is_on(settings: Settings) -> bool:
    return how_to_enable(settings) is None


def refuse_unless_on(settings: Settings) -> None:
    if (why := how_to_enable(settings)) is not None:
        raise ConflictError(why, details={"live_actions": False})


@dataclass(frozen=True)
class Connected:
    """One stored connection. The credential is still sealed."""

    id: str
    organization_id: str
    kind: str
    settings: dict[str, str]

    @property
    def system(self) -> type[System]:
        return SYSTEMS[self.kind]

    @property
    def where(self) -> str:
        return self.system.where(self.settings)


def connected(row: LiveConnectionRecord) -> Connected:
    return Connected(row.id, row.organization_id, row.kind, dict(row.settings))


class Side:
    def __init__(
        self,
        settings: Settings,
        sessions: Callable[[], Session],
        fetch: Send | None = None,
        brake: Brake | None = None,
    ) -> None:
        self.settings = settings
        self.brake = brake or Brake(sessions)
        self._sessions = sessions
        # Tests put a stand-in here.
        self.send: Send = fetch or (no_network if settings.env == "test" else send)

    def allowed(
        self, connection: Connected, *, checking: bool = False, undoing: bool = False
    ) -> None:
        """Raises LiveError when a switch is off. `checking`: a person tries a connection that is
        not switched on yet. The emergency stop holds back neither that, which only reads, nor an
        undo, which may need it."""
        self.allowed_by_settings()
        with self._sessions() as session:
            self.still(session, connection, checking=checking)
            if not checking and not undoing:
                self.not_stopped(session)

    def not_stopped(self, session: Session) -> None:
        if (why := self.brake.why(session)) is not None:
            raise LiveError(why)

    def allowed_by_settings(self) -> None:
        if not is_on(self.settings):
            raise LiveError("Actions on real systems were switched off")

    @staticmethod
    def still(session: Session, connection: Connected, *, checking: bool = False) -> str:
        """The sealed credential, if the connection is there and on."""
        row = LiveRepository(session).get(connection.id)
        title = connection.system.title
        if row is None or row.organization_id != connection.organization_id:
            raise LiveError(f"The connection to {title} was removed")
        if not row.enabled and not checking:
            raise LiveError(f"The connection to {title} is switched off")
        return row.credential_sealed

    def open(
        self,
        connection: Connected,
        seconds: float,
        *,
        read_only: bool,
        checking: bool = False,
        undoing: bool = False,
    ) -> System:
        """A line to that system. Nothing is sent yet."""
        self.allowed_by_settings()
        with self._sessions() as session:
            sealed = self.still(session, connection, checking=checking)
            text = box_for_session(session, self.settings).open(sealed)
        if text is None:
            raise LiveError(
                f"The stored credential for {connection.system.title} can no longer be read: "
                "remove the connection and add it again"
            )
        system = connection.system
        line = Line(
            # Looked up at each request, so that a stand-in can be exchanged.
            lambda request, limit: self.send(request, limit),
            system.title,
            system.hosts(connection.settings),
            seconds,
            allowed=lambda: self.allowed(connection, checking=checking, undoing=undoing),
            read_only=read_only,
        )
        return system(connection.settings, json.loads(text), line)
