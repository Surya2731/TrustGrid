"""Change settings while the app runs (UI-12).

Everything in the process holds the same Settings object, so a change is written into that object
and is in force for the next thing that looks. It is also stored, and `start` puts the stored values
back. What the environment said is remembered from before the first change: that is the default to
go back to.

For the two lists that protect accounts only what was added here is stored. So a name the
environment lists is protected whatever is stored, and one taken out of the environment is not kept
alive by it.
"""

import threading
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from trustgrid.api.locks import bulk_write_lock
from trustgrid.audit.recorder import actor_of, record
from trustgrid.core.config import Settings
from trustgrid.core.errors import AppError, ConflictError
from trustgrid.core.logging import get_logger
from trustgrid.db.platform_setting_repository import CHANGED, PlatformSettingRepository
from trustgrid.settings.catalog import CATALOG, MAX_NAMES, Known

log = get_logger("trustgrid.settings")
Value = bool | int | list[str]
RETRY_SECONDS = 1.0


class InvalidSettingsError(AppError):
    """Nothing was saved. `details` has one entry for each key that is wrong."""

    status_code = 422
    code = "validation_error"

    def __init__(self, problems: Mapping[str, str]) -> None:
        super().__init__(
            "Nothing was saved. " + "; ".join(f"{k}: {why}" for k, why in problems.items()),
            details=[
                {"field": key, "message": why, "type": "value_error"}
                for key, why in problems.items()
            ],
        )


class SettingsChangedError(ConflictError):
    """Whoever sent the change did not know the last one, which it could undo."""

    code = "settings_changed"

    def __init__(self) -> None:
        super().__init__(
            "Somebody changed the settings after you opened them. Nothing was saved. "
            "Look at them again and repeat your change"
        )


@dataclass(frozen=True)
class Current:
    known: Known
    value: Value
    default: Value
    maximum: int | None
    changed: bool
    updated_by: str | None
    updated_at: datetime | None


@dataclass(frozen=True)
class Shown:
    version: str
    items: list[Current]


class SettingsKeeper:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._defaults: dict[str, Value] = {key: self._now(key) for key in CATALOG}
        self._lock = threading.Lock()  # what is stored and what is in force change together
        self._loaded = False
        self._ignored: set[str] = set()  # stored values that do not fit, each logged once
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def loaded(self) -> bool:
        """Whether the stored values are in force. Until then only the accounts the environment
        lists are protected, so nothing may act on a system. `load` tries again at once."""
        return self._loaded

    # At start -----------------------------------------------------------------------------------
    def start(self, sessions: Callable[[], Session]) -> None:
        """Put the stored values in force. The app starts without its database too: then this is
        tried again every second."""
        if self.load(sessions):
            return
        url = make_url(self._settings.db_url)
        if url.get_backend_name() == "sqlite" and url.database in (None, "", ":memory:"):
            return  # one connection for all threads; the first request about settings loads them
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._again, args=(sessions,), name="settings", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def _again(self, sessions: Callable[[], Session]) -> None:
        while not self._stop.wait(RETRY_SECONDS):
            if self.load(sessions, quiet=True):
                return

    def load(self, sessions: Callable[[], Session], *, quiet: bool = False) -> bool:
        """Put the stored values in force, if they are not yet. Returns `loaded`; never raises."""
        if self._loaded:
            return True
        try:
            with sessions() as session, self._lock:
                self._load(session)
        except Exception as error:  # noqa: BLE001 - the app must start without its database too
            if not quiet:
                log.error("settings_not_loaded", kind=type(error).__name__)
        return self._loaded

    def _load(self, session: Session) -> None:
        if self._loaded:
            return
        unprotected = False
        for key, row in PlatformSettingRepository(session).all().items():
            known = CATALOG.get(key)
            try:
                if known is None:
                    raise ValueError("it cannot be changed here")
                value = self._checked(known, self._whole(known, row.value), stored=True)
            except ValueError as error:  # e.g. a newer version allows less: the default stays
                if key not in self._ignored:
                    log.error("stored_setting_ignored", key=key, reason=str(error))
                self._ignored.add(key)
                # Accounts somebody wanted protected are not: that is not a default to go on with.
                unprotected = unprotected or (known is not None and known.only_added)
                continue
            setattr(self._settings, key, value)
        self._loaded = not unprotected

    # Values -------------------------------------------------------------------------------------
    def _now(self, key: str) -> Value:
        value: Value = getattr(self._settings, key)
        return list(value) if isinstance(value, list) else value

    def _whole(self, known: Known, stored: Any) -> Any:
        """What is in force when this is stored."""
        default = self._defaults[known.key]
        if known.only_added and isinstance(default, list) and isinstance(stored, list):
            return [*default, *(name for name in stored if name not in default)]
        return stored

    def _maximum(self, known: Known) -> int | None:
        """Never below what the environment set, or that value could not be entered again."""
        default = self._defaults[known.key]
        return max(known.maximum, default) if known.is_number and isinstance(default, int) else None

    def _checked(self, known: Known, value: Any, *, stored: bool = False) -> Value:
        """The value as it is put in force. Raises ValueError with words for the reader. A stored
        list may be too long by now, because the environment lists more: it still counts."""
        if known.kind == "yes_no":
            if not isinstance(value, bool):  # 1 is not true
                raise ValueError("must be true or false")
            return value
        if known.is_number:
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError("must be a whole number")
            low, high = known.minimum, self._maximum(known)
            if high is None or not low <= value <= high:
                raise ValueError(f"must be between {low} and {high} {known.unit}")
            return value
        if not isinstance(value, list) or not all(isinstance(name, str) for name in value):
            raise ValueError("must be a list of names")
        if any(unicodedata.category(c) in ("Cc", "Cs") for name in value for c in name):
            raise ValueError("a name has a character that cannot be shown")
        try:
            whole: list[str] = getattr(
                Settings.__pydantic_validator__.validate_assignment(
                    self._settings.model_copy(), known.key, value
                ),
                known.key,
            )
        except ValidationError as error:
            raise ValueError(str(error.errors()[0]["msg"]).removeprefix("Value error, ")) from None
        if len(whole) > MAX_NAMES and not stored:
            raise ValueError(f"has more than {MAX_NAMES} names")
        default = self._defaults[known.key]
        kept = default if known.only_added and isinstance(default, list) else []
        if missing := [name for name in kept if name not in whole]:
            raise ValueError(f"{missing[0]} is set in the environment and cannot be taken off here")
        return whole

    # For the routes -----------------------------------------------------------------------------
    def view(self, session: Session) -> Shown:
        with self._lock:
            self._load(session)
            repository = PlatformSettingRepository(session)
            rows = repository.all()
            items = [
                Current(
                    known=known,
                    value=self._now(key),
                    default=self._defaults[key],
                    maximum=self._maximum(known),
                    changed=key in rows,
                    updated_by=rows[key].updated_by if key in rows else None,
                    updated_at=rows[key].updated_at if key in rows else None,
                )
                for key, known in CATALOG.items()
            ]
            return Shown(repository.version(), items)

    def update(self, session: Session, values: Mapping[str, Value | None], *, version: str) -> None:
        """Save them and put them in force, all or none. None goes back to the default. Commits,
        because nobody else may change a setting between that and putting it in force. `version` is
        the one the caller has seen, and it must still be the last.

        Waits for an import or a purge, as every other larger write does. That lock comes first:
        the other way round everybody who reads a setting would wait for the import too."""
        with bulk_write_lock, self._lock:
            if PlatformSettingRepository(session).version() != version:
                raise SettingsChangedError
            self._load(session)
            wanted: dict[str, Value] = {}
            problems: dict[str, str] = {}
            for key, value in values.items():
                known = CATALOG.get(key)
                if known is None:
                    problems[key] = "cannot be changed here"
                    continue
                try:
                    wanted[key] = (
                        self._defaults[key] if value is None else self._checked(known, value)
                    )
                except ValueError as error:
                    problems[key] = str(error)
            if problems:
                raise InvalidSettingsError(problems)
            self._save(session, values, wanted)
            self._put_in_force(wanted)
            self._load(session)  # what was in the way may have been put right

    def _put_in_force(self, wanted: Mapping[str, Value]) -> None:
        """One setting after another, and somebody may look in between. So the lists that protect
        accounts first get what they had and what they will have: a name that moves from one to
        the other is on at least one of them all the time."""
        for key, new in wanted.items():
            now = self._now(key)
            if CATALOG[key].only_added and isinstance(now, list) and isinstance(new, list):
                setattr(self._settings, key, [*now, *(name for name in new if name not in now)])
        for key, new in wanted.items():
            setattr(self._settings, key, list(new) if isinstance(new, list) else new)

    def _save(
        self, session: Session, values: Mapping[str, Value | None], wanted: dict[str, Value]
    ) -> None:
        repository = PlatformSettingRepository(session)
        rows = repository.all()
        before: dict[str, Value] = {}
        after: dict[str, Value] = {}
        who, at = actor_of(session), datetime.now(UTC)
        for key, new in wanted.items():
            kept: Value | None = None if values[key] is None else new
            default = self._defaults[key]
            if CATALOG[key].only_added and isinstance(kept, list) and isinstance(default, list):
                kept = [name for name in kept if name not in default] or None
            stored = rows[key].value if key in rows else None
            if kept == stored:
                continue
            if kept is None:
                repository.remove(key)
            else:
                repository.save(key, kept, by=who.email or who.role, at=at)
            before[key], after[key] = self._now(key), new
        if after:
            record(session, CHANGED, target_type="settings", before=before, after=after)
            session.commit()


def keeper_of(app: FastAPI) -> SettingsKeeper:
    """The app's own, made on first use when the app was built without one."""
    found = getattr(app.state, "settings_keeper", None)
    if not isinstance(found, SettingsKeeper):
        found = SettingsKeeper(app.state.settings)
        app.state.settings_keeper = found
    return found
