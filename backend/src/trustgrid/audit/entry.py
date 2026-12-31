"""One audit entry, its hash, and the check of a whole log (FND-06). Pure code: no database.

Every entry carries a hash of its own content. A log is checked in order of its sequence number:

  changed         a row's content no longer matches its hash (it was edited);
  missing_before  the sequence jumps (a row was removed from the start or the middle).

`head` is one digest over every row hash in order. Someone who keeps it (for example in a ticket
or a printout) can later see that rows were cut off the end, which no check of the rows alone can
show, because nothing after them points back. An attacker who can rewrite the whole database can
rewrite hashes too; the log is tamper-evident against edits made without also redoing the hashes
and against the application's own interface, which has no way to change or delete an entry.
"""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

GENESIS = "0" * 64


@dataclass(frozen=True)
class AuditEntry:
    id: str
    occurred_at: datetime
    organization_id: str | None
    actor_id: str | None
    actor_email: str | None
    actor_role: str
    action: str
    target_type: str | None
    target_id: str | None
    before: dict[str, Any] | None
    after: dict[str, Any] | None
    request_id: str | None


@dataclass(frozen=True)
class StoredEntry:
    seq: int
    entry: AuditEntry
    hash: str


@dataclass(frozen=True)
class Problem:
    seq: int
    kind: Literal["changed", "missing_before"]


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    checked: int
    head: str
    problems: list[Problem] = field(default_factory=list)


def _canonical(entry: AuditEntry) -> bytes:
    """The entry as one fixed text: a list (so a value cannot slide into another field), keys
    sorted, time in UTC to the microsecond."""
    parts = [
        entry.id,
        entry.occurred_at.astimezone(UTC).isoformat(timespec="microseconds"),
        entry.organization_id,
        entry.actor_id,
        entry.actor_email,
        entry.actor_role,
        entry.action,
        entry.target_type,
        entry.target_id,
        entry.before,
        entry.after,
        entry.request_id,
    ]
    return json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def entry_hash(entry: AuditEntry) -> str:
    return hashlib.sha256(_canonical(entry)).hexdigest()


def verify_log(rows: Iterable[StoredEntry]) -> VerifyResult:
    """Check rows given in sequence order. A clean log starts at 1 and has no gaps."""
    problems: list[Problem] = []
    head = GENESIS
    expected = 1
    checked = 0
    for row in rows:
        checked += 1
        if row.seq != expected:
            problems.append(Problem(row.seq, "missing_before"))
        if entry_hash(row.entry) != row.hash:
            problems.append(Problem(row.seq, "changed"))
        head = hashlib.sha256(f"{head}{row.hash}".encode()).hexdigest()
        expected = row.seq + 1
    return VerifyResult(ok=not problems, checked=checked, head=head, problems=problems)
