"""Write a scenario into an organization: its events, and the people, keys, integrations, assets
and list entries the story needs (PLT-04). It never commits."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from sqlalchemy.orm import Session

from trustgrid.datagen.scenarios import ScenarioResult
from trustgrid.db.exposure_repository import InfrastructureRepository, PeopleRepository
from trustgrid.db.reference_repository import ReferenceRepository
from trustgrid.db.repositories import (
    CredentialRepository,
    EventRepository,
    IdentityRepository,
    IntegrationRepository,
    RoleRepository,
)
from trustgrid.schemas.event import Event

Ids = Callable[[str], str]


@dataclass(frozen=True)
class Written:
    events: list[Event]  # the scenario's events, as they are in the database
    added: int


def ids_for(organization_id: str, scenario_id: str) -> Ids:
    """Ids that are the same each time a scenario is played into an organization, and differ
    between organizations: an event id is unique in the whole database."""
    base = f"trustgrid:scenario:{organization_id}:{scenario_id}:"
    return lambda known: str(uuid5(NAMESPACE_URL, base + known))


def _moved(values: dict[str, Any], shift: timedelta) -> dict[str, Any]:
    return {k: v + shift if isinstance(v, datetime) else v for k, v in values.items()}


def write_events(session: Session, script: ScenarioResult, shift: timedelta, ids: Ids) -> Written:
    events = [
        event.model_copy(update={"id": ids(event.id), "ts": event.ts + shift})
        for event in (*script.attack_events, *script.benign_events)
    ]
    added, _ = EventRepository(session).insert_new(events)
    return Written(events, added)


def write_inventory(
    session: Session, script: ScenarioResult, shift: timedelta, ids: Ids, now: datetime
) -> None:
    """Whatever the organization has already, by its own key, is left as it is."""
    identities = IdentityRepository(session)
    known = identities.existing_by_key({i.source for i in script.identities})
    mine: dict[str, str] = {}  # the script's id -> the stored one, for those added here
    for identity in script.identities:
        if (identity.source, identity.external_id) in known:
            continue
        mine[identity.id] = ids(identity.id)
        times = {
            name: moment + shift
            for name in ("last_login", "account_created")
            if (moment := getattr(identity, name)) is not None
        }
        identities.add(identity.model_copy(update={"id": mine[identity.id], **times}))
    session.flush()  # roles and credentials refer to them

    def of(item: Any, *dates: str) -> Any:
        changes = {n: m + shift for n in dates if (m := getattr(item, n)) is not None}
        return item.model_copy(
            update={"id": ids(item.id), "identity_id": mine[item.identity_id], **changes}
        )

    RoleRepository(session).add_many(
        [of(r, "granted_at") for r in script.roles if r.identity_id in mine]
    )
    CredentialRepository(session).add_many(
        [of(c, "issued_at", "last_used") for c in script.credentials if c.identity_id in mine]
    )
    integrations = IntegrationRepository(session)
    apps = integrations.existing_by_key()
    integrations.add_many(
        [
            _moved(i, shift)
            for i in script.integrations
            if (i["source"], i["external_id"]) not in apps
        ],
        synthetic=True,
    )
    for repository, key, rows in (
        (InfrastructureRepository(session), "name", script.assets),
        (PeopleRepository(session), "reference", script.people),
    ):
        there = repository.existing()
        repository.add_many([r for r in rows if r[key] not in there], synthetic=True, now=now)
    lists = ReferenceRepository(session)
    for name, entries in script.lists.items():
        for entry in entries:
            starts = None if entry.starts_at is None else entry.starts_at + shift
            ends = None if entry.ends_at is None else entry.ends_at + shift
            if not lists.has(name, entry.value, entry.scope, starts, ends):
                lists.add(
                    name, entry.value, scope=entry.scope, starts_at=starts, ends_at=ends,
                    note="From a demo scenario", synthetic=True, created_at=now,
                )  # fmt: skip
