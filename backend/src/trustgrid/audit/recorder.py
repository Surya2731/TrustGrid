"""Writing audit entries (FND-06).

`record` adds one entry to the session, so it is committed or rolled back with the change it
describes: a change that failed leaves no entry, and a change never goes unrecorded because a later
step failed. Call it just before the commit. The actor comes from the signed-in user the request
was bound to (api/deps.py); a change made with no request, such as loading the demo, is recorded
as `system`.

Never put a secret in `before` or `after`: names that suggest one are refused, so a mistake fails
loudly in a test instead of writing a password into a log nobody can edit.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from trustgrid.audit.entry import AuditEntry, entry_hash
from trustgrid.core.request_context import request_id_var
from trustgrid.db.models import AuditRecord
from trustgrid.db.tenancy import current_organization

_KEY = "audit_actor"
# A value named like one of these is refused. Flags such as `must_change_password` are fine.
_SECRET_NAME = re.compile(
    r"^(password|passwd|pwd|temporary_password|new_password|old_password)$"
    r"|secret|token|hash|private|recovery_code",
    re.I,
)


@dataclass(frozen=True)
class AuditActor:
    user_id: str | None
    email: str | None
    role: str


SYSTEM = AuditActor(None, None, "system")


def bind_actor(session: Session, actor: AuditActor) -> None:
    """Say who the changes made through this session are by."""
    session.info[_KEY] = actor


def actor_of(session: Session) -> AuditActor:
    found = session.info.get(_KEY)
    return found if isinstance(found, AuditActor) else SYSTEM


def _plain(value: Any) -> Any:
    """Only plain JSON values go into the log, so what is stored is what is hashed."""
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float):
        return value
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="seconds")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Enum):
        return _plain(value.value)
    if isinstance(value, Mapping):
        return clean_values(value)
    if isinstance(value, list | tuple | set | frozenset):
        items = sorted(value, key=str) if isinstance(value, set | frozenset) else value
        return [_plain(v) for v in items]
    raise TypeError(f"cannot record a {type(value).__name__} in the audit log")


def clean_values(values: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if values is None:
        return None
    for key in values:
        if _SECRET_NAME.search(key):
            raise ValueError(f"the audit log must not hold a value named {key!r}")
    return {str(k): _plain(v) for k, v in values.items()}


def record(
    session: Session,
    action: str,
    *,
    target_type: str | None = None,
    target_id: str | None = None,
    before: Mapping[str, Any] | None = None,
    after: Mapping[str, Any] | None = None,
    organization_id: str | None = None,
    actor: AuditActor | None = None,
) -> None:
    who = actor or actor_of(session)
    entry = AuditEntry(
        id=str(uuid4()),
        occurred_at=datetime.now(UTC),
        organization_id=organization_id or current_organization(session),
        actor_id=who.user_id,
        actor_email=who.email,
        actor_role=who.role,
        action=action,
        target_type=target_type,
        target_id=target_id,
        before=clean_values(before),
        after=clean_values(after),
        request_id=request_id_var.get() or None,
    )
    session.add(
        AuditRecord(
            id=entry.id,
            occurred_at=entry.occurred_at,
            organization_id=entry.organization_id,
            actor_id=entry.actor_id,
            actor_email=entry.actor_email,
            actor_role=entry.actor_role,
            action=entry.action,
            target_type=entry.target_type,
            target_id=entry.target_id,
            before=entry.before,
            after=entry.after,
            request_id=entry.request_id,
            hash=entry_hash(entry),
        )
    )
