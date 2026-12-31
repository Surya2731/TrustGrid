"""Runs playbooks outside the request, so that the console can follow them (RSP-01).

A run that may start is a row in the database, so nothing is lost between an approval or a
detection and the worker, and there is no queue to keep in step. Each worker looks for such rows
when it is woken and every second, and takes one by setting its start time: whoever sets it is the
only one to do that run. Several workers, so that a step that hangs in one organization does not
keep another waiting.

One server process for one database, as everywhere in TRUSTGRID (see api/locks.py). A second one
that starts takes the runs of the first for left behind and closes them. That is safe, though not
wanted: the first notices before it stores its next step, and does nothing more.
"""

import threading
from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import FastAPI
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.response.adapters import Registry, load_adapters
from trustgrid.response.engine import Engine
from trustgrid.response.live.http import Send
from trustgrid.response.live.side import Side
from trustgrid.response.stop import Brake
from trustgrid.response.store import PlaybookStore
from trustgrid.response.units import own_transactions
from trustgrid.settings.service import SettingsKeeper, keeper_of

logger = get_logger("trustgrid.response")
WORKERS = 4
POLL_SECONDS = 1.0


class ResponseRuntime:
    """What the API process keeps for playbooks. Until `start`, and always on a database in memory
    (which has one connection for all threads), a run is done inside the request that starts it."""

    def __init__(
        self,
        settings: Settings,
        sessions: Callable[[], Session],
        *,
        store: PlaybookStore | None = None,
        adapters: Registry | None = None,
        keeper: SettingsKeeper | None = None,
        send: Send | None = None,
    ) -> None:
        """`keeper` knows whether the protected accounts were read from the database: until then
        nothing may act. `send` stands in for the network in tests."""
        self.settings = settings
        self.adapters = load_adapters() if adapters is None else adapters
        self.store = store or PlaybookStore.of(settings)
        self._sessions = sessions
        self.keeper = keeper
        self.brake = Brake(sessions)
        self.live = Side(settings, sessions, send, self.brake)
        self.engine = Engine(
            settings,
            self.store,
            self.adapters,
            own_transactions(sessions),
            ready=self.ready,
            live=self.live,
            brake=self.brake,
        )
        self._threads: list[threading.Thread] = []
        self._work = threading.Semaphore(0)
        self._recovering = threading.Lock()
        self._left_since: datetime | None = None  # set while runs may be left from before then

    def ready(self) -> bool:
        """Whether the protected accounts that were saved in the app are in force. It costs
        nothing once they are, and tries again at once until then."""
        return self.keeper is None or self.keeper.load(self._sessions)

    def _in_memory(self) -> bool:
        url = make_url(self.settings.db_url)  # from the settings: the database may be away
        return url.get_backend_name() == "sqlite" and url.database in (None, "", ":memory:")

    def start(self) -> None:
        """Close what a stopped server left, then take work. Call it once, when the app starts."""
        if self._threads:
            return
        self._left_since = datetime.now(UTC)
        try:
            self._recover()
        except Exception as error:  # noqa: BLE001 - the app must start without its database too
            logger.error("playbook_recovery_failed", kind=type(error).__name__)
        if self._in_memory():
            return
        self.store.watch(True)
        self.engine.stopping.clear()
        self._threads = [
            threading.Thread(target=self._loop, name=f"playbooks-{n}", daemon=True)
            for n in range(WORKERS)
        ]
        for thread in self._threads:
            thread.start()

    def _recover(self) -> None:
        """Close what was left, once. When the database is away it stays to be done, and nothing
        is run before it is. Runs that were approved since the start are not left behind."""
        with self._recovering:
            if self._left_since is None:
                return
            if closed := self.engine.recover(self._left_since):
                logger.warning("playbook_runs_cut_off", runs=closed)
            self._left_since = None

    def stop(self) -> None:
        """Finish the steps that are being done and close their runs."""
        self.engine.stopping.set()
        for _ in self._threads:
            self._work.release()
        for thread in self._threads:
            thread.join(timeout=5)
        if self._threads:
            self.store.watch(False)
        self._threads = []

    def begin(self, run_id: str) -> None:
        """Start an approved run: wake a worker, or do it here when there is none. The approval
        must be committed."""
        if self._threads:
            self._work.release()
        else:
            self._recover()
            self.engine.execute(run_id)

    def run_pending(self) -> int:
        """Do every run that may start, here and now. Returns how many this call did."""
        self._recover()
        self.engine.finish_what_is_left()
        done = 0
        while ended := sum(self.engine.execute(run_id) for run_id in self.engine.queued()):
            done += ended  # an organization may have had more than can run at once
        return done

    def _loop(self) -> None:
        while not self.engine.stopping.is_set():
            self._work.acquire(timeout=POLL_SECONDS)
            if self.engine.stopping.is_set():
                return
            try:
                self.store.look()  # here, so that detection does not have to
                self.run_pending()
            except Exception as error:  # noqa: BLE001 - e.g. the database is away: try next time
                logger.error("playbook_worker_failed", kind=type(error).__name__)


def runtime_of(app: FastAPI) -> ResponseRuntime:
    """The app's own, made on first use when the app was built without one."""
    found = getattr(app.state, "response", None)
    if not isinstance(found, ResponseRuntime):
        found = ResponseRuntime(app.state.settings, app.state.session_factory)
        app.state.response = found
    if found.keeper is None:
        found.keeper = keeper_of(app)
    return found
