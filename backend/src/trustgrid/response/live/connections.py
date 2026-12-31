"""Connecting real systems (RSP-10). The caller holds the write lock and commits, except for
`probe`, which asks the system and must be called with no transaction open.

A credential goes in, is stored sealed like those of the collectors, and never comes out: not in an
answer, a log, the audit log or an error. So what is refused names a key that we know, and never a
value or a key that somebody made up.
"""

import json
import re
from collections.abc import Mapping
from datetime import datetime
from uuid import uuid4

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgrid.audit.recorder import actor_of, record
from trustgrid.auth.secret_box import SecretBox
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, InvalidRequestError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.db.live_repository import LiveRepository
from trustgrid.db.models import LiveConnectionRecord
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.tenancy import current_organization, organization_for_insert
from trustgrid.guided import ORGANIZATION_ID as GUIDED_DEMO
from trustgrid.response.live.errors import WRONG, LiveError
from trustgrid.response.live.side import (
    STAND_INS_ONLY,
    SYSTEMS,
    Connected,
    Side,
    connected,
    refuse_unless_on,
)
from trustgrid.response.live.systems import SettingSpec
from trustgrid.response.units import scoped

logger = get_logger("trustgrid.response")
CHECK_SECONDS = 20.0
NOT_CHECKED = f"Not checked yet: check it before you switch it on. {STAND_INS_ONLY}"


def _values(
    given: Mapping[str, str], wanted: Mapping[str, SettingSpec], what: str, *, lower: bool
) -> dict[str, str]:
    for key in given:
        if key not in wanted:
            # Not repeated: it could be the credential itself, typed in the wrong place.
            raise InvalidRequestError(
                f"There is a {what} that this system does not have. It has: {', '.join(wanted)}"
            )
    found = {}
    for key, spec in wanted.items():
        value = given.get(key, "").strip()
        value = value.lower() if lower else value
        if not value:
            raise InvalidRequestError(f"The {what} {key} is missing", details={"key": key})
        if not re.fullmatch(spec.pattern, value):
            raise InvalidRequestError(
                f"The {what} {key} does not look right: it is {spec.example}", details={"key": key}
            )
        found[key] = value
    return found


class ConnectionService:
    def __init__(self, session: Session, settings: Settings, box: SecretBox) -> None:
        self._session = session
        self._settings = settings
        self._box = box
        self._repository = LiveRepository(session)

    def _get(self, connection_id: str) -> LiveConnectionRecord:
        found = self._repository.get(connection_id)
        if found is None:
            raise NotFoundError("Connection not found")
        return found

    def _record(self, row: LiveConnectionRecord, action: str, **values: object) -> None:
        with scoped(self._session, row.organization_id):  # also when it is staff, who see all
            record(
                self._session,
                f"live_connection.{action}",
                target_type="live_connection",
                target_id=row.id,
                **values,  # type: ignore[arg-type]
            )

    def _organization(self) -> str:
        """Whose it will be. Never the guided demo's (UI-14), whose people are made up, and that
        one does not count when there is only one other: the rule of api/deps.py."""
        named = current_organization(self._session)
        every = OrganizationRepository(self._session).ids(limit=3)
        known = [one for one in every if one != GUIDED_DEMO]
        if named == GUIDED_DEMO or (named is None and every and not known):
            raise ConflictError("The guided demo's organization cannot have a real system")
        if named is None and len(known) > 1:
            raise InvalidRequestError(
                "There is more than one organization: name the one to use with the "
                "X-Organization header"
            )
        return named or (known[0] if known else organization_for_insert(self._session))

    def create(
        self,
        kind: str,
        name: str,
        settings: Mapping[str, str],
        credential: Mapping[str, str],
        now: datetime,
    ) -> LiveConnectionRecord:
        refuse_unless_on(self._settings)
        system = SYSTEMS[kind]
        if not (called := name.strip()):
            raise InvalidRequestError("Give the connection a name", details={"key": "name"})
        kept = _values(settings, system.spec.settings, "setting", lower=True)
        sealed = self._box.seal(
            json.dumps(_values(credential, system.spec.credential, "credential", lower=False))
        )
        organization_id = self._organization()
        there = ConflictError(
            f"{system.title} is connected already. Remove that connection to add another"
        )
        if kind in self._repository.of(organization_id):
            raise there
        try:
            with self._session.begin_nested():
                row = self._repository.add(
                    {
                        "id": str(uuid4()),
                        "organization_id": organization_id,
                        "kind": kind,
                        "name": called,
                        "enabled": False,
                        "settings": kept,
                        "credential_sealed": sealed,
                        "checked_at": None,
                        "problem": NOT_CHECKED,
                        "created_by": actor_of(self._session).email or "system",
                        "created_at": now,
                    }
                )
        except IntegrityError:  # another process was first
            raise there from None
        self._record(row, "created", after={"kind": kind, "enabled": False, "settings": kept})
        return row

    def switch(self, connection_id: str, enabled: bool) -> LiveConnectionRecord:
        """Off always works. On needs the settings, and a check that found it working."""
        row = self._get(connection_id)
        if enabled:
            refuse_unless_on(self._settings)
            if row.checked_at is None or row.problem is not None:
                raise ConflictError(
                    "Check this connection first: it can be switched on once its last check found "
                    "it working"
                )
        if row.enabled != enabled:
            before = {"kind": row.kind, "enabled": row.enabled}
            self._repository.change(row.id, {"enabled": enabled})
            self._record(row, "updated", before=before, after={**before, "enabled": enabled})
        return self._get(connection_id)

    def to_check(self, connection_id: str) -> Connected:
        found = connected(self._get(connection_id))
        refuse_unless_on(self._settings)
        return found

    def checked(self, asked: Connected, problem: str | None, now: datetime) -> LiveConnectionRecord:
        """Store what `probe` found. One that is on stays on when it no longer works: its runs
        then fail with the reason, and it is the person's decision to switch it off."""
        row = self._get(asked.id)
        values = {"problem": problem} if problem else {"problem": None, "checked_at": now}
        self._repository.change(row.id, values)
        self._record(row, "checked", after={"kind": row.kind, "works": problem is None})
        return self._get(asked.id)

    def delete(self, connection_id: str) -> None:
        """Always possible, because it is a way to stop everything. What live runs changed there
        can be undone again once the same tenant is connected again."""
        row = self._get(connection_id)
        left = self._repository.still_undoable(row.organization_id, row.kind)
        self._record(
            row,
            "deleted",
            before={"kind": row.kind, "enabled": row.enabled, "settings": dict(row.settings)},
            after={"runs_that_need_it_for_undo": left},
        )
        self._repository.delete(row.id)


def probe(side: Side, asked: Connected) -> str | None:
    """One read of the system. Returns what is wrong, or None."""
    try:
        side.open(asked, CHECK_SECONDS, read_only=True, checking=True).check()
    except LiveError as error:
        return str(error)[:500]
    except Exception as error:  # noqa: BLE001 - the kind only: the text could hold the credential
        logger.error("live_check_failed", kind=type(error).__name__)
        return WRONG
    return None
