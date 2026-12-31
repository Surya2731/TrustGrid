"""Who an event is about, and which values may join alerts into one incident (TEL-04).

An alert is joined to others by its keys: `person:` (an identity and everything IDN-09 links to
it), `user:` (a login or its email as a log wrote it), `device:`, `ip:` and `session:`. Sharing one
must mean something, so these are left out:

* a login that several people hold, and generic accounts (`admin`, `shared-ops`: IDN-08's names);
* a name that one log source gives to more than one actor id: everybody who assumes the AWS role
  `PlatformRole` shows up under that name, each with an id of their own;
* the built-in accounts every host has, such as `NT AUTHORITY\\SYSTEM`;
* an address, device or session that more than MAX_PEOPLE different people used successfully in the
  events that were read: an office, a VPN exit, a kiosk. Failed attempts do not count, so the
  address of a password spray still joins what came out of it;
* the people of an alert that names more than MAX_PEOPLE of them (a spray over forty accounts is
  about the address, not about forty people);
* loopback addresses.
"""

import ipaddress
from collections import defaultdict
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.repositories import IdentityRepository
from trustgrid.detect.engine import DetectEvent
from trustgrid.detect.names import split_login
from trustgrid.identity.correlation_service import emails_of, run_correlation
from trustgrid.identity.shared import generic_match

MAX_PEOPLE = 3
_BUILT_IN = frozenset(  # the last part of a name such as NT AUTHORITY\\SYSTEM, and Windows' ids
    {
        "system", "localsystem", "local system", "local service", "network service", "localservice",
        "networkservice", "anonymous logon", "iusr", "nobody", "daemon", "www-data", "unknown", "-",
        "n/a", "null", "none", "s-1-5-7", "s-1-5-18", "s-1-5-19", "s-1-5-20", "s-1-0-0",
    }
)  # fmt: skip
_THINGS = (("ip", "src_ip"), ("device", "device_id"), ("session", "session_id"))


@dataclass(frozen=True)
class Who:
    token: str  # the same for every login of one person
    identity_id: str | None
    keys: frozenset[str]


class Directory:
    """The identities of one organization, by login."""

    def __init__(
        self,
        rows: Iterable[Any] = (),
        person_of: dict[str, str] | None = None,
        generic_names: Collection[str] = (),
    ) -> None:
        self.rows = {row.id: row for row in rows}
        self._person_of = person_of or {}
        self._generic = frozenset(generic_names)
        self._holders: dict[str, set[str]] = defaultdict(set)
        self._named: dict[str, set[str]] = defaultdict(set)  # by the login without its domain
        self._domains: dict[str, set[str]] = defaultdict(set)  # that a name is used with
        for row in self.rows.values():
            for login in {
                row.external_id.strip().lower(),
                *emails_of(row.external_id, row.raw_attributes or {}),
            }:
                self._holders[login].add(row.id)
                if (named := split_login(login)) is not None:
                    self._named[named[0]].add(row.id)
                    self._domains[named[0]].add(named[1])
        self._known: dict[tuple[str, str], Who] = {}

    @classmethod
    def load(cls, session: Session, settings: Settings) -> "Directory":
        people, _ = run_correlation(session, settings)
        return cls(
            IdentityRepository(session).orphan_rows(),
            {a.identity_id: person.id for person in people.people for a in person.accounts},
            settings.generic_names,
        )

    def _person(self, identity_id: str) -> str:
        return self._person_of.get(identity_id, identity_id)

    def who(self, actor_id: str, actor_name: str) -> Who:
        key = (actor_id, actor_name)
        if key not in self._known:
            self._known[key] = self._work_out(actor_id, actor_name)
        return self._known[key]

    def saw(self, logins: Iterable[str]) -> None:
        """Logins in the events: they too show that two people have one name."""
        for login in logins:
            if (named := split_login(login)) is not None:
                self._domains[named[0]].add(named[1])
        self._known.clear()

    def _ambiguous(self, name: str) -> bool:
        """Whether it is in use with two domains. CORP and corp.example can be the same one, which
        nothing tells us, so only domains of one kind are compared."""
        domains = self._domains[name] - {""}
        dotted = sum(1 for d in domains if "." in d)
        return dotted > 1 or len(domains) - dotted > 1

    def _work_out(self, actor_id: str, actor_name: str) -> Who:
        first, second = actor_id.strip().lower(), actor_name.strip().lower()
        logins = [first]
        if second and second != first and not any(c.isspace() for c in second):
            logins.append(second)  # a display name such as "Sam Lee" is not a login
        found: dict[str, list[str]] = {}  # person -> their identities these logins name
        usable = []
        for login in logins:
            holders = self._holders.get(login, set())
            people = {self._person(i) for i in holders}
            if len(people) > 1:
                continue  # held by several people: it says nothing about which one
            usable.append(login)
            for holder in sorted(holders):
                found.setdefault(self._person(holder), []).append(holder)
        person = next(iter(found)) if len(found) == 1 else None
        identity_id: str | None = None
        if person is not None:  # the account whose own login was used, before one linked by email
            identity_id = min(
                found[person],
                key=lambda i: (self.rows[i].external_id.strip().lower() not in logins, i),
            )
        if (
            _built_in(actor_id)
            or _built_in(actor_name)
            or generic_match(actor_name, actor_id, self._generic) is not None
        ):
            return Who(person or first, identity_id, frozenset())
        keys = {f"user:{login}" for login in usable}
        if not found:
            # A computer says CORP\\ann, a cloud ann and an identity provider ann@corp.example: one
            # person, unless the name is in use with another domain too. Which of their accounts
            # it is stays unknown. Every host has an administrator, so shared names say nothing.
            named = {n[0] for login in usable if (n := split_login(login)) is not None}
            names = {
                name
                for name in named
                if not self._ambiguous(name) and generic_match(name, name, self._generic) is None
            }
            same = {self._person(i) for name in names for i in self._named.get(name, ())}
            if len(same) < 2:
                keys |= {f"user:{name}" for name in names}
                person = next(iter(same), None)
        if person is not None:
            keys.add(f"person:{person}")
        return Who(person or first, identity_id, frozenset(keys))


def _built_in(login: str) -> bool:
    text = login.strip().lower()
    return text in _BUILT_IN or text.rsplit("\\", 1)[-1] in _BUILT_IN


def _usable(kind: str, value: str) -> bool:
    if kind != "ip":
        return True
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (address.is_loopback or address.is_unspecified)


class Keys:
    """The keys of alerts, judged against the events that were read."""

    def __init__(self, directory: Directory, events: Sequence[DetectEvent]) -> None:
        self._directory = directory
        directory.saw({login for e in events for login in (e.actor_id, e.actor_name)})
        ids: dict[tuple[str, str], str] = {}  # a source's name -> the actor id it was seen with
        self._reused: set[tuple[str, str]] = set()
        for event in events:
            named = (event.source_id, event.actor_name.strip().lower())
            if ids.setdefault(named, event.actor_id) != event.actor_id:
                self._reused.add(named)
        self._users: dict[tuple[str, str], set[str]] = defaultdict(set)
        for event in events:
            if event.outcome != "success":
                continue
            token = self.who(event).token
            for kind, name in _THINGS:
                if value := getattr(event, name):
                    users = self._users[(kind, value.lower())]
                    if len(users) <= MAX_PEOPLE:  # one past the limit is all we need to know
                        users.add(token)

    def who(self, event: DetectEvent) -> Who:
        """The person behind the event, not going by a name that its source uses for several."""
        reused = (event.source_id, event.actor_name.strip().lower()) in self._reused
        return self._directory.who(event.actor_id, "" if reused else event.actor_name)

    def shared(self, kind: str, value: str) -> bool:
        return len(self._users.get((kind, value.lower()), ())) > MAX_PEOPLE

    def of(self, events: Sequence[DetectEvent]) -> set[str]:
        people = {self.who(e) for e in events}
        found: set[str] = set()
        if len({p.token for p in people}) <= MAX_PEOPLE:
            for person in people:
                found |= person.keys
        for event in events:
            for kind, name in _THINGS:
                value = getattr(event, name)
                if value and _usable(kind, value) and not self.shared(kind, value):
                    found.add(f"{kind}:{value.lower()}")
        return found
