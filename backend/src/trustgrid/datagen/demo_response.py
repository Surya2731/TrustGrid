"""The demo's simulated systems, and playbook runs in every state a person meets (RSP-01 to RSP-04).

The systems hold the demo's own accounts, apps, keys and hosts, and those of every scenario, so that
a scenario that is played later has something to contain. The runs are made by the real planner and
engine on the demo's own incidents: one waits for approval, the others are over.
"""

from collections.abc import Iterable
from datetime import datetime, timedelta
from functools import cache
from itertools import chain
from typing import Any, Literal
from zlib import crc32

from pydantic import SecretStr
from sqlalchemy.orm import Session

from trustgrid.audit.recorder import AuditActor, actor_of, bind_actor
from trustgrid.core.config import Settings
from trustgrid.datagen.demo_incidents import ADMIN, ANALYST
from trustgrid.datagen.generator import run_script
from trustgrid.datagen.scenarios import REGISTRY
from trustgrid.db.auth_repository import UserRepository
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.models import IncidentRecord
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.detect.names import address_kind, split_login
from trustgrid.response.adapters import State, load_adapters
from trustgrid.response.automatic import on_incident
from trustgrid.response.engine import Engine
from trustgrid.response.runs import RunService, case_of, reject
from trustgrid.response.store import PlaybookStore
from trustgrid.response.targets import Resolver
from trustgrid.response.trail import made_up
from trustgrid.response.units import one_session, scoped
from trustgrid.schemas.user import Role, UserAccount

# What TRUSTGRID_PROTECTED_ACCOUNTS is in the demo's story. The run that waits does not touch this
# account, so it can be approved without that setting as well.
PROTECTED = ("liam.brooks@example.test",)
_KEY_TYPES = ("access_key", "api_key", "token")
_Wanted = tuple[str, str, State]
_Mode = Literal["approval", "auto"]


# The simulated systems ------------------------------------------------------------------------
def _account(ref: str, *, enabled: bool = True) -> _Wanted:
    return (
        "account",
        ref,
        {
            "enabled": enabled,
            "sessions": 1 + crc32(ref.lower().encode()) % 4 if enabled else 0,
            "must_change_password": False,  # nosec B105
            "mfa_enrolled": True,
        },
    )


def _grant(ref: str, app: str, account: str, *, active: bool = True) -> _Wanted:
    return "grant", ref, {"active": active, "app": app, "account": account}


def _key(ref: str, account: str) -> _Wanted:
    return "key", ref, {"version": 1, "rotated_at": None, "account": account}


def _host(ref: str) -> _Wanted:
    name = ref.lower()
    roles = {"esx": "hypervisor", "vcsa": "hypervisor", "srv": "server", "fin-srv": "server",
             "runner": "server"}  # fmt: skip
    role = next((r for start, r in roles.items() if name.startswith(start)), "workstation")
    return "host", ref, {"isolated": False, "role": role}


def _address(ref: str) -> _Wanted:
    return "address", ref, {"blocked": False}


@cache
def _cast() -> tuple[tuple[str, str, tuple[tuple[str, Any], ...]], ...]:
    """What the scenarios are about, whichever of them is played."""
    found: list[_Wanted] = []
    logins: set[str] = set()
    for scenario in REGISTRY:
        script = run_script(scenario)
        found += [_account(i.external_id) for i in script.identities]
        found += [
            _grant(i.external_id, i.external_id, i.external_id)
            for i in script.identities
            if i.source == "saas"
        ]
        for event in chain(script.attack_events, script.benign_events):
            login = event.actor.name if "@" in (event.actor.name or "") else event.actor.id
            if login.startswith("arn:"):
                login = event.actor.name or login
            logins.add(login)
            attributes = event.attributes or {}
            if key := attributes.get("access_key_id"):
                found.append(_key(str(key), login))
            if event.device_id:
                found.append(_host(event.device_id))
            for address in (event.src_ip, attributes.get("destination_ip")):
                if address and address_kind(str(address)) == "external":
                    found.append(_address(str(address)))
    # One person has several logins in the logs. They get one account, by their address if it is
    # known; CORP\ann is found by it, and a bare `ann` through her identity.
    whole = sorted(name for name in logins if "@" in name)
    people = {split[0] for name in whole if (split := split_login(name)) is not None}
    found += [_account(name) for name in whole]
    found += [
        _account(name)
        for name in sorted(logins - set(whole))
        if (split := split_login(name)) is None or split[0] not in people
    ]
    return tuple((kind, ref, tuple(state.items())) for kind, ref, state in found)


def seed_simulated_targets(session: Session, organization_id: str, now: datetime) -> int:
    """Add what is missing to the simulated systems of one organization, and return how many that
    were. What is there keeps its state, so it can be called again. The caller commits."""
    repository = ResponseRepository(session)
    with scoped(session, organization_id):
        wanted: list[_Wanted] = []
        for login, enabled in repository.demo_accounts(organization_id):
            wanted.append(_account(login, enabled=enabled))
        for ref, app, owner, enabled in repository.demo_grants(organization_id):
            wanted.append(_grant(ref, app, owner or "", active=enabled))
        for ref, owner in repository.demo_keys(organization_id, _KEY_TYPES):
            wanted.append(_key(ref, owner))
        wanted += [
            ("host", name, {"isolated": False, "role": "hypervisor"})
            for name in repository.demo_hypervisors(organization_id)
        ]
        wanted.append(_key("AKIAEXAMPLE00000RAO1", "dev.rao"))  # who the logs name without it
        wanted += [(kind, ref, dict(state)) for kind, ref, state in _cast()]
        added = repository.add_targets(organization_id, wanted, now)
        # The rest are names that only the logs of the open incidents have.
        for incident in _open(session):
            found = Resolver(session, case_of(session, incident))
            more = [
                *(_account(n) for n in _unknown(found, "actors")),
                *(_host(n) for n in _unknown(found, "hosts")),
                *(_address(n) for n in _unknown(found, "addresses", "destinations")),
                *(_key(n, "") for n in _unknown(found, "keys")),
            ]
            added += repository.add_targets(organization_id, more, now)
        return added


def _unknown(found: Resolver, *names: str) -> Iterable[str]:
    kinds: dict[str, Any] = {"actors": "account", "hosts": "host", "keys": "key"}
    for name in names:
        for one in found.find(name, kinds.get(name, "address")):
            if one.target is None and one.name:
                yield one.name


# The runs --------------------------------------------------------------------------------------
class _Clock:
    """Each look is two seconds later, so that a run takes as long as a real one would."""

    def __init__(self, start: datetime) -> None:
        self._next = start

    def __call__(self) -> datetime:
        now, self._next = self._next, self._next + timedelta(seconds=2)
        return now


def _settings(mode: _Mode) -> Settings:
    """The defaults, whatever is set where the demo is loaded."""
    return Settings.model_construct(
        jwt_secret=SecretStr(""), action_mode=mode, protected_accounts=list(PROTECTED)
    )


def _open(session: Session) -> list[IncidentRecord]:
    """The generated ones: nothing is made up about what really happened."""
    found = [row.incident for row in IncidentRepository(session).search(limit=1000).items]
    return sorted(
        (i for i in found if i.status != "closed" and i.synthetic), key=lambda i: i.number
    )


class _Story:
    """The runs of one organization."""

    def __init__(
        self, session: Session, now: datetime, analyst: UserAccount, boss: UserAccount
    ) -> None:
        self._session = session
        self._now = now
        self._analyst = AuditActor(analyst.id, analyst.email, analyst.role)
        self.boss = AuditActor(boss.id, boss.email, boss.role)
        self._store = PlaybookStore()  # the built-in ones: your own may say anything
        self._adapters = load_adapters()

    def after(self, incident: IncidentRecord, minutes: int) -> datetime:
        return min(incident.opened_at + timedelta(minutes=minutes), self._now)

    def ask(
        self, incident: IncidentRecord, playbook: str, at: datetime, *, dry_run: bool = False
    ) -> str:
        bind_actor(self._session, self._analyst)
        service = RunService(self._session, _settings("approval"), self._store, self._adapters)
        return service.ask(playbook, incident.id, at, dry_run=dry_run).id

    def approve(self, run_id: str, at: datetime) -> Engine:
        bind_actor(self._session, self.boss)
        settings = _settings("approval")
        RunService(self._session, settings, self._store, self._adapters).approve(run_id, at)
        self._session.flush()
        engine = Engine(
            settings, self._store, self._adapters, one_session(self._session),
            clock=_Clock(at + timedelta(seconds=1)),
        )  # fmt: skip
        engine.execute(run_id)
        return engine

    def reject(self, run_id: str, reason: str, at: datetime) -> None:
        bind_actor(self._session, self.boss)
        reject(self._session, run_id, reason, at)

    def by_itself(self, incident: IncidentRecord, mode: _Mode, at: datetime) -> list[str]:
        """What detection would have started when the incident opened, in that mode."""
        return on_incident(
            self._session, incident.id, settings=_settings(mode), playbooks=self._store, now=at
        )


def _tell(session: Session, story: _Story) -> None:
    done: set[str] = set()
    for incident in _open(session):
        rules = set(ResponseRepository(session).alert_rules(incident.id))
        part = _part_of(incident, rules)
        if part is None or part in done:
            continue
        done.add(part)
        if part == "contained":
            playbook = "PB-001" if incident.severity == "critical" else "PB-006"
            run_id = story.ask(incident, playbook, story.after(incident, 6))
            story.approve(run_id, story.after(incident, 9))
        elif part == "undone":
            run_id = story.ask(incident, "PB-003", story.after(incident, 5))
            engine = story.approve(run_id, story.after(incident, 8))
            why = "IT installed the tool for a planned repair, ticket CHG-1088"
            engine.undo(run_id, why, story.boss)
        elif part == "blocked":  # and then the analyst looks what else could be done
            story.by_itself(incident, "auto", story.after(incident, 1))
            story.ask(incident, "PB-004", story.after(incident, 11), dry_run=True)
        elif part == "rejected":
            why = "Called on the number on file: they are in a payment run until noon"
            for run_id in story.by_itself(incident, "approval", story.after(incident, 1)):
                story.reject(run_id, why, story.after(incident, 7))
        else:
            story.by_itself(incident, "approval", story.after(incident, 1))


def _part_of(incident: IncidentRecord, rules: set[str]) -> str | None:
    """What this incident shows. Every organization has one of each kind."""
    if incident.status == "contained":
        return "contained" if "DR-001" in rules or incident.severity == "critical" else None
    if {"DR-003", "DR-009"} <= rules:
        return "blocked"  # it is about a protected account, among others
    if incident.status == "open":
        for rule, part in (("DR-018", "undone"), ("DR-002", "rejected"), ("DR-013", "waiting")):
            if rule in rules:
                return part
    return None


def load_demo_response(session: Session, now: datetime) -> None:
    """For every organization, once the demo's incidents and logins exist. The caller commits."""
    users = UserRepository(session)
    analyst, admin = users.get_by_email(ANALYST), users.get_by_email(ADMIN)
    before = actor_of(session)
    try:
        with made_up(session):
            for organization_id in IncidentRepository(session).active_organizations():
                with scoped(session, organization_id):
                    seed_simulated_targets(session, organization_id, now)
                    if analyst is None or admin is None:
                        continue
                    own = [
                        user
                        for email in sorted(IncidentRepository(session).people_of(organization_id))
                        if (user := users.get_by_email(email)) and user.role is Role.ENTERPRISE
                    ]
                    _tell(session, _Story(session, now, analyst, own[0] if own else admin))
    finally:
        bind_actor(session, before)
    session.flush()
