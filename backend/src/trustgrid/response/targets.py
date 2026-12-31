"""Who and what an incident is about, as targets of the simulated systems (RSP-01).

Never a guess. A name is a target only when it is the same login, the same device id, the same
address; a name that fits two accounts, or none, gives a step that did nothing and says so. In
particular a login without a domain is not taken for somebody's email address, and the help-desk
agent who reset a password is not taken for the person whose password it was.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.db.incident_repository import reference
from trustgrid.db.models import AlertRecord, IncidentRecord, SimulatedTargetRecord
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.detect.names import address_kind, person_of, split_login, target_account
from trustgrid.incidents.people import MAX_PEOPLE
from trustgrid.response.adapters import TargetKind
from trustgrid.response.guardrails import NOBODY, Somebody, named

MAX_ALERTS = 200  # the most urgent ones; a run says when there were more
_WORDS = {
    "account": "account", "grant": "OAuth grant", "key": "key", "host": "host",
    "address": "address",
}  # fmt: skip


# How the logs write that somebody let an app in: Okta, Entra ID (as in DR-004).
_CONSENT = frozenset({"app_oauth2_as_consent_grant", "consent_to_application"})


@dataclass(frozen=True)
class Found:
    """One thing a step was to act on. `target` is None when the simulated systems have no such
    thing, and `why` then says what was looked for."""

    name: str | None
    target: SimulatedTargetRecord | None = None
    why: str | None = None


@dataclass(frozen=True)
class _Login:
    """One actor as the logs name it: an id, and a name when that says who it is."""

    ids: tuple[str, ...]
    shown: str
    system: str | None = None  # the real system whose log it is from, if that is known


@dataclass(frozen=True)
class Wanted:
    """One thing to look for in the real systems (RSP-10): every exact name it has, and what the
    logs know of who it is. `quiet`: that it is not there is nothing to tell."""

    names: tuple[str, ...]  # that say themselves whose they are: ann@corp.example, an ARN, a key
    shown: str
    who: Somebody = NOBODY
    quiet: bool = False
    # `jsmith` is somebody in each system, and not the same one. So such a login is looked up only
    # in the system it is from: (system, login). Anywhere else it can only be the system's own id.
    local: tuple[tuple[str, str], ...] = ()
    ids: tuple[str, ...] = ()  # everything the logs call it

    def names_in(self, system: str) -> tuple[str, ...]:
        mine = [name for of, name in self.local if of == system]
        return tuple(dict.fromkeys((*self.names, *mine)))

    @property
    def bare(self) -> tuple[str, ...]:
        """The logs' own names that say nothing of whose they are."""
        return tuple(n for n in self.ids if n not in self.names)


@dataclass
class Case:
    """An incident as playbooks see it."""

    incident: IncidentRecord
    rules: list[str]
    facts: dict[str, Any] = field(init=False)  # for triggers, conditions and messages

    def __post_init__(self) -> None:
        i = self.incident
        self.facts = {
            "reference": reference(i.number),
            "severity": i.severity,
            "status": i.status,
            "priority": i.priority,
            "surfaces": list(i.surfaces),
            "labels": list(i.labels or ()),
            "entities": list(i.entities),
            "rules": self.rules,
        }


def _unique(found: Iterable[Found]) -> list[Found]:
    kept: dict[str, Found] = {}
    for one in found:
        kept.setdefault((one.target.id if one.target else f"?{one.name}").casefold(), one)
    return list(kept.values())


def same_login(one: str, other: str) -> bool:
    """CORP\\ann and ann@corp.example, in any letter case. Both must name a domain, and the same
    one: `ann` alone could be anybody's."""
    a, b = split_login(one), split_login(other)
    if a is None or b is None or a[0] != b[0] or not a[1] or not b[1]:
        return False
    if ("." in a[1]) == ("." in b[1]):
        return a[1] == b[1]
    return a[1].split(".")[0] == b[1].split(".")[0]


# How a source of logs or identities is called when it is one of the systems of live/.
_SYSTEMS = {
    "okta": "okta", "entra": "entra", "entraid": "entra", "azuread": "entra", "azure": "entra",
    "aad": "entra", "aws": "aws",
}  # fmt: skip


def system_of(*sources: str) -> str | None:
    """The real system that these all are, such as `okta-prod`. None: it is not known."""
    each = [{_SYSTEMS.get(w) for w in re.split(r"[^a-z0-9]+", s.lower())} - {None} for s in sources]
    found = set().union(*each)
    return found.pop() if len(found) == 1 and all(each) else None


def _says_whose(name: str) -> bool:
    return "@" in name or "\\" in name or name.lower().startswith("arn:")


class Resolver:
    def __init__(self, session: Session, case: Case) -> None:
        self._repository = ResponseRepository(session)
        self._incident = case.incident
        self._organization_id = case.incident.organization_id
        self._accounts_of: dict[str, list[Found]] = {}
        # What the logs say of who an account, or the owner of a key or grant, is. By target id.
        self.known: dict[str, Somebody] = {}

    @cached_property
    def _all_alerts(self) -> list[AlertRecord]:
        return self._repository.alerts(self._incident.id, MAX_ALERTS + 1)

    @property
    def too_many_alerts(self) -> bool:
        return len(self._all_alerts) > MAX_ALERTS

    @property
    def _alerts(self) -> list[AlertRecord]:
        return self._all_alerts[:MAX_ALERTS]

    @cached_property
    def _events(self) -> dict[str, Any]:
        wanted = [event_id for alert in self._alerts for event_id in alert.event_ids]
        return self._repository.events(wanted, self._organization_id)

    @cached_property
    def _logins(self) -> dict[str, str]:
        return {i: login for i, (_, login) in self._logins_from.items()}

    @cached_property
    def _logins_from(self) -> dict[str, tuple[str, str]]:
        ids = {a.identity_id for a in self._alerts if a.identity_id}
        return self._repository.logins_of(ids)

    @cached_property
    def _real_logins_from(self) -> dict[str, tuple[str, str]]:
        """Without made-up people: they must not lead to anybody real."""
        ids = {a.identity_id for a in self._alerts if a.identity_id}
        return self._repository.logins_of(ids, real_only=True)

    def _events_of(self, alert: AlertRecord) -> list[Any]:
        return [self._events[i] for i in alert.event_ids if i in self._events]

    def _also(self, target: SimulatedTargetRecord, who: Somebody) -> None:
        self.known[target.id] = self.known.get(target.id, NOBODY).and_also(who)

    # Who is behind it ---------------------------------------------------------------------------
    @cached_property
    def _people_of(self) -> dict[str, dict[str, Somebody]]:
        """By alert: the accounts it is about and everybody who did something in it. A login that
        failed says nothing about whose the address is, unless the alert is about that account."""
        found: dict[str, dict[str, Somebody]] = {}
        for alert in self._alerts:
            mine = found.setdefault(alert.id, {})
            ids = frozenset({alert.identity_id} if alert.identity_id else ())
            for login in self._who(alert):
                who = named(*login.ids, login.shown).and_also(Somebody(identity_ids=ids))
                mine[login.shown] = mine.get(login.shown, NOBODY).and_also(who)
            for event in self._events_of(alert):
                if event.outcome != "failure":
                    shown = event.actor_name or event.actor_id
                    who = named(event.actor_id, event.actor_name)
                    mine[shown] = mine.get(shown, NOBODY).and_also(who)
        return found

    def people(self) -> dict[str, Somebody]:
        """Everybody behind the incident, by the name the logs show."""
        found: dict[str, Somebody] = {}
        for mine in self._people_of.values():
            for shown, who in mine.items():
                found[shown] = found.get(shown, NOBODY).and_also(who)
        return found

    def users_of(self, ref: str) -> set[str]:
        """The names of those behind the alerts in which this host or address is."""
        wanted = ref.lower()
        found: set[str] = set()
        for alert in self._alerts:
            things = {k.partition(":")[2].lower() for k in alert.correlation_keys}
            things.add(alert.entity.lower())
            for event in self._events_of(alert):
                more = (event.attributes or {}).get("destination_ip")
                things |= {str(v).lower() for v in (event.device_id, event.src_ip, more) if v}
            if wanted in things:
                found |= self._people_of[alert.id].keys()
        return found

    # The entry point ----------------------------------------------------------------------------
    def find(self, name: str, kind: TargetKind) -> list[Found]:
        """The targets of that kind behind ${incident.<name>}."""
        if name in ("actor", "actors"):
            accounts = self._accounts(every=name == "actors")
            found = accounts if kind == "account" else self._held_by(accounts, kind)
        elif name == "hosts":
            found = self._named("host", self._hosts())
        elif name == "addresses":
            found = self._named("address", self._from_keys("ip"))
        elif name == "destinations":
            found = self._named("address", self._destinations())
        elif name == "grants":
            found = self._grants()
        else:
            found = self._keys()
        if not found:
            found = [Found(None, why=f"The incident names no {_WORDS[kind]}")]
        return _unique(found)

    def _named(self, kind: TargetKind, names: Iterable[str]) -> list[Found]:
        names = list(dict.fromkeys(n for n in names if n))
        held = {t.ref.lower(): t for t in self._repository.targets_named(
            self._organization_id, kind, names)}  # fmt: skip
        return [
            Found(held[n.lower()].ref, held[n.lower()])
            if n.lower() in held
            else self._unknown(n, kind)
            for n in names
        ]

    @staticmethod
    def _unknown(name: str, kind: TargetKind) -> Found:
        return Found(name[:255], why=f"No {_WORDS[kind]} {name[:200]} in the simulated systems")

    # Accounts -----------------------------------------------------------------------------------
    def _accounts(self, *, every: bool) -> list[Found]:
        """Those of the most urgent alert that has any, or those of every alert."""
        found: list[Found] = []
        for alert in self._alerts:
            mine = self._accounts_in(alert)
            if mine and not every:
                return mine
            found += mine
        return found

    def _accounts_in(self, alert: AlertRecord) -> list[Found]:
        if alert.id not in self._accounts_of:
            found = [self._account(login, alert) for login in self._who(alert)]
            self._accounts_of[alert.id] = _unique(found)
        return self._accounts_of[alert.id]

    def _who(self, alert: AlertRecord) -> list[_Login]:
        """The accounts the alert is about. Its entity says so when it is one: then the others in
        its events (who reset the password, say) are not. When it is a device, a session or an
        address, it is about those who used it successfully, if they are few."""
        entity, events = alert.entity.lower(), self._events_of(alert)
        if not events:  # they were deleted: only what the alert itself says is left
            return [_Login((alert.entity,), alert.entity, system_of(*alert.sources))]
        actors, targets = [], []
        for event in events:
            names = (event.actor_id.lower(), event.actor_name.lower())
            whose = person_of(event.actor_id, event.actor_name)  # ann@corp, as DR-001 says it
            if entity in (*names, *(target_account(n) for n in names), whose):
                actors.append(event)
            elif event.target_id and entity in (
                event.target_id.lower(), target_account(event.target_id),
            ):  # fmt: skip
                targets.append(event)
        if actors:
            return self._actors(actors, alert)
        if targets:
            system = system_of(*{e.source_id for e in targets})
            return [_Login((t,), t, system) for t in dict.fromkeys(e.target_id for e in targets)]
        used = [
            e for e in events
            if entity in (str(v).lower() for v in (e.device_id, e.session_id, e.src_ip) if v)
        ]  # fmt: skip
        logins = self._actors([e for e in used if e.outcome != "failure"], alert)
        return logins if len(logins) <= MAX_PEOPLE else []

    def _actors(self, events: Sequence[Any], alert: AlertRecord) -> list[_Login]:
        """A name counts only when correlation let it: some logs give one name to many actors."""
        usable = {k[5:] for k in alert.correlation_keys if k.startswith("user:")}
        found: dict[str, _Login] = {}
        sources: dict[str, set[str]] = {}
        for event in events:
            ids = [event.actor_id]
            sources.setdefault(event.actor_id.lower(), set()).add(event.source_id)
            if event.actor_name.strip().lower() in usable:
                ids.append(event.actor_name.strip())
            found[event.actor_id.lower()] = _Login(tuple(ids), event.actor_name or event.actor_id)
        return [replace(one, system=system_of(*sources[key])) for key, one in found.items()]

    def _account(self, login: _Login, alert: AlertRecord) -> Found:
        names = list(login.ids)
        who = named(*names, login.shown)
        if alert.identity_id:  # set only when all of it is about one person
            who = who.and_also(Somebody(identity_ids=frozenset({alert.identity_id})))
            if alert.identity_id in self._logins:
                names.append(self._logins[alert.identity_id])
        held = {t.ref.lower(): t for t in self._repository.targets_named(
            self._organization_id, "account", names)}  # fmt: skip
        for name in names:
            if (target := held.get(name.lower())) is not None:
                self._also(target, who)
                return Found(target.ref, target)
        for name in names:
            split = split_login(name)
            if split is None or not split[1]:
                continue
            like = self._repository.accounts_like(self._organization_id, split[0])
            same = [t for t in like if same_login(name, t.ref)]
            if len(same) == 1:
                self._also(same[0], who)
                return Found(same[0].ref, same[0])
            if same:
                refs = ", ".join(t.ref for t in same[:5])
                return Found(
                    name[:255], why=f"{name} could be any of {refs}: do this by hand"[:500]
                )
        return self._unknown(login.shown, "account")

    # Grants and keys ----------------------------------------------------------------------------
    def _held_by(self, accounts: Sequence[Found], kind: TargetKind) -> list[Found]:
        """The grants an account gave, or its keys, in whatever way its login is written there."""
        held = [a.target for a in accounts if a.target is not None]
        refs = [t.ref for t in held]
        mine = {
            t.id: t
            for t in self._repository.targets_where(self._organization_id, kind, "account", refs)
        }
        for ref in refs:
            if (split := split_login(ref)) is not None and split[1]:
                for target in self._repository.held_like(self._organization_id, kind, split[0]):
                    if same_login(ref, str(target.state.get("account") or "")):
                        mine[target.id] = target
        for target in mine.values():
            owner = str(target.state.get("account") or "")
            for account in held:
                if owner.lower() == account.ref.lower() or same_login(owner, account.ref):
                    self._also(target, self.known.get(account.id, NOBODY))
        if mine:
            return [Found(t.ref, t) for t in sorted(mine.values(), key=lambda t: t.ref)]
        if not refs:
            return list(accounts)  # unknown accounts: that is what there is to say
        shown = ", ".join(refs[:3]) + (f" and {len(refs) - 3} more" if len(refs) > 3 else "")
        return [Found(None, why=f"{shown} has no {_WORDS[kind]}"[:500])]

    def _grants(self) -> list[Found]:
        """The apps that acted, and the ones somebody let in. An app somebody only signed in to
        has nothing to do with it. Apps are known by their id, or by a name that only one has."""
        acted: list[str] = []
        let_in: list[str] = []
        for alert in self._alerts:
            for event in self._events_of(alert):
                acted += [event.actor_id, event.actor_name]
                if event.target_id and event.action.lower() in _CONSENT:
                    let_in.append(event.target_id)
        names = [*let_in, *acted]
        by_ref = {t.ref.lower(): t for t in self._repository.targets_named(
            self._organization_id, "grant", names)}  # fmt: skip
        by_app: dict[str, list[SimulatedTargetRecord]] = {}
        for target in self._repository.targets_where(self._organization_id, "grant", "app", names):
            by_app.setdefault(str(target.state["app"]).lower(), []).append(target)
        found = []
        for name in dict.fromkeys(names):
            if (mine := by_ref.get(name.lower())) is not None:
                found.append(Found(mine.ref, mine))
            elif len(same := by_app.get(name.lower(), [])) == 1:
                found.append(Found(same[0].ref, same[0]))
            elif same:
                why = f"{len(same)} OAuth grants are called {name}: do this by hand"
                found.append(Found(name[:255], why=why[:500]))
            elif name in let_in:
                found.append(self._unknown(name, "grant"))
        return found

    def _keys(self) -> list[Found]:
        """The keys the events name; for an alert whose events name none, those of its accounts."""
        used: dict[str, Somebody] = {}  # who used each key: that is whose it is
        others: list[Found] = []
        for alert in self._alerts:
            mine = False
            for event in self._events_of(alert):
                if key := (event.attributes or {}).get("access_key_id"):
                    mine = True
                    who = named(event.actor_id, event.actor_name)
                    used[str(key)] = used.get(str(key), NOBODY).and_also(who)
            if not mine:
                accounts = [a for a in self._accounts_in(alert) if a.target is not None]
                others += [f for f in self._held_by(accounts, "key") if f.target is not None]
        found = self._named("key", used)
        for one in found:
            if one.target is not None:
                for key, who in used.items():
                    if key.lower() == one.target.ref.lower():
                        self._also(one.target, who)
        return [*found, *others]

    # The same for the real systems --------------------------------------------------------------
    def wanted(self, name: str, kind: TargetKind) -> list[Wanted]:
        """What to look for behind ${incident.<name>}. Only the logs and the directory count here,
        never what the simulated systems hold."""
        if kind == "account" and name in ("actor", "actors"):
            found: list[Wanted] = []
            for alert in self._alerts:
                mine = [self._login(login, alert) for login in self._who(alert)]
                if mine and name == "actor":
                    return mine
                found += mine
            return found
        events = [event for alert in self._alerts for event in self._events_of(alert)]
        if kind == "grant" and name == "grants":
            apps: dict[str, Wanted] = {}
            for e in events:
                if e.target_id and e.action.lower() in _CONSENT:
                    apps[e.target_id] = Wanted((e.target_id,), e.target_id, named(e.target_id))
            for e in events:
                who = named(e.actor_id, e.actor_name)
                apps.setdefault(e.actor_id, Wanted((e.actor_id,), e.actor_name, who, quiet=True))
            return list(apps.values())
        if kind == "key" and name == "keys":
            keys: dict[str, Somebody] = {}
            for e in events:
                if key := (e.attributes or {}).get("access_key_id"):
                    who = named(e.actor_id, e.actor_name)
                    keys[str(key)] = keys.get(str(key), NOBODY).and_also(who)
            return [Wanted((key,), key, who) for key, who in keys.items()]
        return []

    def _login(self, login: _Login, alert: AlertRecord) -> Wanted:
        names, who = list(login.ids), named(*login.ids, login.shown)
        local = [(login.system, n) for n in names if login.system and not _says_whose(n)]
        if alert.identity_id:  # set only when all of it is about one person
            who = who.and_also(Somebody(identity_ids=frozenset({alert.identity_id})))
            source, known_as = self._real_logins_from.get(alert.identity_id, ("", ""))
            if (system := system_of(source)) is not None:
                local.append((system, known_as))
        entity = split_login(alert.entity)  # which can say the company when the event does not
        if entity and entity[0] in {s[0] for n in (*names, login.shown) if (s := split_login(n))}:
            who = who.and_also(named(alert.entity))
        return Wanted(
            tuple(dict.fromkeys(n for n in names if _says_whose(n))),
            login.shown,
            who,
            local=tuple(dict.fromkeys(local)),
            ids=tuple(dict.fromkeys(names)),
        )

    # Hosts and addresses ------------------------------------------------------------------------
    def _from_keys(self, kind: str) -> list[str]:
        """The values correlation found to mean something: not a kiosk, a VPN exit or an office."""
        start = f"{kind}:"
        return [
            k.removeprefix(start)
            for alert in self._alerts
            for k in alert.correlation_keys
            if k.startswith(start)
        ]

    def _hosts(self) -> list[str]:
        devices = self._from_keys("device")
        for alert in self._alerts:  # a rule about a device is about it, however many use it
            if any((e.device_id or "").lower() == alert.entity.lower()
                   for e in self._events_of(alert)):  # fmt: skip
                devices.append(alert.entity)
        return devices

    def _destinations(self) -> list[str]:
        return [
            str(value)
            for alert in self._alerts
            for e in self._events_of(alert)
            if (value := (e.attributes or {}).get("destination_ip"))
            and address_kind(str(value)) == "external"
        ]
