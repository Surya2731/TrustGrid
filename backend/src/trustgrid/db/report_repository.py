"""What reports and exports read beyond the lists themselves (RSP-09, UI-11). It never commits."""

from collections.abc import Collection
from dataclasses import dataclass, field
from itertools import batched
from typing import cast

from sqlalchemy import Table, func, select
from sqlalchemy.orm import Session

from trustgrid.db.models import EventRecord, IdentityRecord, IntegrationRecord, OrganizationRecord

_CHUNK = 500  # ids in one IN list


# What the logs call an account that something was done to.
_ACCOUNTS = ("user", "iam_user", "aws::iam::user", "service_account", "serviceaccount", "account")


@dataclass
class Names:
    # (id, name or id, whether it failed) of those who did something
    actors: set[tuple[str, str, bool]] = field(default_factory=set)
    # (id or login, action, whether it failed) of accounts that something was done to
    targets: set[tuple[str, str, bool]] = field(default_factory=set)
    devices: set[str] = field(default_factory=set)
    addresses: set[str] = field(default_factory=set)


def names_in(session: Session, event_ids: Collection[str], organization_id: str) -> Names:
    """Who and what these events name. Only the names are read: a large incident has very many
    events. The organization is asked for in a way no index answers, or SQLite takes that index
    and reads everything the organization has for each few hundred ids."""
    e = cast(Table, EventRecord.__table__).c
    failed = e.outcome == "failure"
    found = Names()
    for ids in batched(event_ids, _CHUNK):
        mine = (e.id.in_(ids), func.coalesce(e.organization_id, "") == organization_id)
        for actor_id, name, did_fail, device, address in session.execute(
            select(
                e.actor_id,
                func.coalesce(func.nullif(e.actor_name, ""), e.actor_id),
                failed,
                e.device_id,
                e.src_ip,
            )
            .where(*mine)
            .distinct()
        ):
            if name:
                found.actors.add((actor_id, name, bool(did_fail)))
            if device:
                found.devices.add(device)
            if address:
                found.addresses.add(address)
        for target, action, did_fail in session.execute(
            select(e.target_id, e.action, failed)
            .where(*mine, func.lower(e.target_type).in_(_ACCOUNTS))
            .distinct()
        ):
            if target:
                found.targets.add((target, action, bool(did_fail)))
    return found


def organization_names(session: Session) -> dict[str, str]:
    """By id. Only for rows that the reader has already: it names every organization."""
    query = select(OrganizationRecord.id, OrganizationRecord.name)
    return dict(session.execute(query).tuples().all())


def owners(
    session: Session, model: type[IdentityRecord] | type[IntegrationRecord]
) -> dict[str, str]:
    """The organization of each identity or integration, by its id. The session's organization
    applies here as everywhere."""
    return dict(session.execute(select(model.id, model.organization_id)).tuples().all())
