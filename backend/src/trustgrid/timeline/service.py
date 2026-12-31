"""Who or what a timeline is about, and which names to look for in the events (TEL-03).

Events name an actor by the login the source saw (`actor_id`, `actor_name`); an identity is known
by its `external_id` and the email addresses in its record. A person with accounts in several
systems therefore appears under several logins. For an identity the timeline looks for all of the
logins of the person it is linked to (IDN-09), unless asked not to.

A login that another identity outside the person also holds (a shared `admin` account) cannot be
attributed to one person, so its events are left out and the login is reported as excluded. Unknown
is never read as a match.
"""

import ipaddress
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import NotFoundError
from trustgrid.db.repositories import EventRepository, IdentityRepository
from trustgrid.identity.correlation_service import emails_of, run_correlation
from trustgrid.incidents.privacy import leave_out_registrations

Kind = Literal["identity", "user", "device", "ip"]
KINDS: tuple[Kind, ...] = ("identity", "user", "device", "ip")


@dataclass(frozen=True)
class Alias:
    identity_id: str
    source: str
    login: str
    name: str
    via: Literal["self", "link"]  # the identity asked for, or one linked to it


@dataclass(frozen=True)
class Resolved:
    kind: Kind
    label: str
    values: tuple[str, ...]  # lower-case logins, device ids or the normalized address
    identity_id: str | None = None
    aliases: tuple[Alias, ...] = ()
    excluded_logins: tuple[str, ...] = ()


def _logins(row: Any) -> set[str]:
    return set(emails_of(row.external_id, row.raw_attributes or {})) | {
        row.external_id.strip().lower()
    }


def _address(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return None


def _identity(
    session: Session, settings: Settings, row: Any, rows: list[Any], aliases: bool
) -> Resolved:
    members = {row.id}
    if aliases:
        correlation, _ = run_correlation(session, settings)
        for person in correlation.people:
            ids = {account.identity_id for account in person.accounts}
            if row.id in ids:
                members = ids | {row.id}
                break
    by_id = {r.id: r for r in rows}
    chosen = [by_id[i] for i in sorted(members) if i in by_id]
    logins: set[str] = set()
    for member in chosen:
        logins |= _logins(member)
    held_elsewhere: set[str] = set()
    for other in rows:
        if other.id not in members:
            held_elsewhere |= _logins(other) & logins
    return Resolved(
        kind="identity",
        label=row.name or row.external_id,
        values=tuple(sorted(logins - held_elsewhere)),
        identity_id=row.id,
        aliases=tuple(
            Alias(
                m.id,
                m.source,
                m.external_id,
                m.name or "",
                "self" if m.id == row.id else "link",
            )
            for m in chosen
        ),
        excluded_logins=tuple(sorted(held_elsewhere)),
    )


def resolve(
    session: Session,
    settings: Settings,
    entity: str,
    kind: Kind | None = None,
    *,
    aliases: bool = True,
) -> Resolved:
    """Work out who `entity` is. Without `kind`: an identity id, then an address, then a login that
    exactly one identity holds, then a login seen in events, then a device. Raises NotFoundError
    if nothing is known about it. From here on the session leaves out the events that registered a
    candidate or contractor when the reader may not see those people."""
    leave_out_registrations(session)
    text = entity.strip()
    rows = IdentityRepository(session).orphan_rows()
    events = EventRepository(session)
    if kind in (None, "identity"):
        found = next((r for r in rows if r.id == text), None)
        if found is None and kind is None and _address(text) is None:
            holders = [r for r in rows if text.lower() in _logins(r)]
            found = holders[0] if len(holders) == 1 else None
        if found is not None:
            return _identity(session, settings, found, rows, aliases)
        if kind == "identity":
            raise NotFoundError("No identity with this id")
    if kind in (None, "ip") and (address := _address(text)) is not None:
        return Resolved("ip", address, (address,))
    if kind == "ip":
        raise NotFoundError("This is not an IP address")
    lowered = text.lower()
    if kind in (None, "user") and (kind == "user" or events.has_actor(lowered)):
        return Resolved("user", text, (lowered,))
    if kind in (None, "device") and (kind == "device" or events.has_device(lowered)):
        return Resolved("device", text, (lowered,))
    raise NotFoundError("Nothing is known about this entity")
