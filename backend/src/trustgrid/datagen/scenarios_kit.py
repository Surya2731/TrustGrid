"""What the scripted scenarios are made of: the result, a cast of people, and one helper for each
kind of log.

The helpers write an event the way our own parser gives that vendor's record: the action, the
fields and above all the spelling of a login, which differs between sources. Priya Nair is
`priya.nair@corp.example` at the identity provider, `CORP\\priya.nair` on Windows, `priya.nair` at
the proxy and an ARN in the cloud. Rules have to cope with that, so the data must not hide it.

Everything is made up. Addresses are from the documentation ranges (RFC 5737) or private, domains
end in .example, and command lines are text in a log record, never anything that runs.
"""

import random
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from trustgrid.detect.lists import ListEntry
from trustgrid.ingest.prompts import snippet, topics
from trustgrid.schemas.credential import Credential
from trustgrid.schemas.event import (
    Actor,
    ActorType,
    Event,
    Geo,
    Outcome,
    SourceType,
    Surface,
    Target,
)
from trustgrid.schemas.identity import Identity, IdentityClass
from trustgrid.schemas.role import RoleGrant

NextId = Callable[[], str]
DOMAIN = "corp.example"
AWS = "arn:aws:iam::123456789012:user/"
KB, MB, GB = 1024, 1024**2, 1024**3


@dataclass(frozen=True)
class ScenarioResult:
    """Events, and the rest of the estate the story needs. `lists` are what people keep
    (detect/lists.py); the lists the product works out itself follow from the inventory: roles,
    credentials, integrations and assets."""

    identities: list[Identity] = field(default_factory=list)
    attack_events: list[Event] = field(default_factory=list)
    benign_events: list[Event] = field(default_factory=list)
    expected: dict[str, Any] = field(default_factory=dict)
    lists: dict[str, list[ListEntry]] = field(default_factory=dict)
    roles: list[RoleGrant] = field(default_factory=list)
    credentials: list[Credential] = field(default_factory=list)
    integrations: list[dict[str, Any]] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    people: list[dict[str, Any]] = field(default_factory=list)


ScenarioScript = Callable[[datetime, NextId, list[Identity]], ScenarioResult]


@dataclass(frozen=True)
class Place:
    country: str
    city: str
    lat: float
    lon: float

    @property
    def geo(self) -> Geo:
        return Geo(country=self.country, city=self.city, lat=self.lat, lon=self.lon)


BERLIN = Place("DE", "Berlin", 52.52, 13.40)
LEEDS = Place("GB", "Leeds", 53.80, -1.55)
DENVER = Place("US", "Denver", 39.74, -104.99)
OSAKA = Place("JP", "Osaka", 34.69, 135.50)
BUCHAREST = Place("RO", "Bucharest", 44.43, 26.10)
LAGOS = Place("NG", "Lagos", 6.52, 3.38)
SAO_PAULO = Place("BR", "Sao Paulo", -23.55, -46.63)


@dataclass(frozen=True)
class Person:
    """One member of staff, with the spelling each source has for them."""

    login: str  # first.last
    ip: str  # their address inside the network
    home: Place = BERLIN
    office: str = "192.0.2.10"  # the address the outside world sees
    kind: ActorType = ActorType.HUMAN

    @property
    def email(self) -> str:
        return f"{self.login}@{DOMAIN}"

    @property
    def name(self) -> str:
        return self.login.replace(".", " ").title()

    @property
    def device(self) -> str:
        return f"WS-{self.login.split('.')[-1].upper()}"

    @property
    def windows(self) -> str:
        return f"CORP\\{self.login}"

    @property
    def okta(self) -> Actor:
        """Okta gives an id of its own, and the login as the name."""
        code = f"00u{self.login.replace('.', '').replace('-', '')}"[:20].ljust(20, "0")
        return Actor(id=code, type=self.kind, name=self.email)

    @property
    def aws(self) -> Actor:
        return Actor(id=f"{AWS}{self.login}", type=self.kind, name=self.login)

    @property
    def saas(self) -> Actor:
        return Actor(id=self.email, type=self.kind, name=self.name)


def service(login: str, ip: str) -> Person:
    return Person(login, ip, kind=ActorType.MACHINE)


class Scene:
    """Collects the events of one scenario. `attack=True` marks what the intruder did (or made
    somebody do); it goes into the labels and never into the event."""

    def __init__(self, start: datetime, next_id: NextId, scenario: str) -> None:
        self.start = start
        self._next = next_id
        self.id = next_id
        self.rng = random.Random(f"{scenario}-people")  # noqa: S311 # nosec B311 - made-up data
        self.people: list[dict[str, Any]] = []
        self.attack: list[Event] = []
        self.benign: list[Event] = []

    def at(self, day: int, clock: str) -> datetime:
        """Day 0 is the Monday the week starts on. The clock is UTC."""
        hours, minutes = clock.split(":")[:2]
        return self.start + timedelta(days=day, hours=int(hours), minutes=int(minutes))

    def add(
        self,
        when: datetime,
        source: SourceType,
        surface: Surface,
        actor: Actor,
        action: str,
        *,
        attack: bool = False,
        target: tuple[str, str] | None = None,
        ok: bool | None = True,
        ip: str | None = None,
        device: str | None = None,
        session: str | None = None,
        place: Place | None = None,
        source_id: str | None = None,
        **attributes: Any,
    ) -> Event:
        event = Event(
            id=self._next(),
            ts=when,
            source_type=source,
            source_id=source_id or f"{source.value}-01",
            surface=surface,
            actor=actor,
            action=action,
            target=None if target is None else Target(type=target[0], id=target[1]),
            outcome=(Outcome.UNKNOWN if ok is None else Outcome.SUCCESS if ok else Outcome.FAILURE),
            src_ip=ip,
            device_id=device,
            session_id=session,
            geo=None if place is None else place.geo,
            attributes={k: v for k, v in attributes.items() if v is not None},
            synthetic=True,
        )
        (self.attack if attack else self.benign).append(event)
        return event

    # Identity provider ----------------------------------------------------------------------------
    def idp(
        self,
        when: datetime,
        who: Person,
        action: str,
        target: Person | tuple[str, str] | str | None = None,
        **more: Any,
    ) -> Event:
        """Any Okta event. A person as the target is an account, a text is an app
        that asks for consent."""
        if isinstance(target, Person):
            more["target"] = ("User", target.email)
        elif target is not None:
            more["target"] = ("PublicClientApp", target) if isinstance(target, str) else target
        more.setdefault("ip", who.office)
        more.setdefault("place", who.home)
        return self.add(when, SourceType.IDP, Surface.IDENTITY, who.okta, action, **more)

    def login(self, when: datetime, who: Person, app: str = "Corp Portal", **more: Any) -> Event:
        more.setdefault("device", who.device)
        more.setdefault("target", ("AppInstance", app))
        more.setdefault("session", f"idx-{who.login}-{when:%d%H%M}")
        return self.idp(when, who, "login", **more)

    # Endpoint: Sysmon ---------------------------------------------------------------------------
    def process(
        self, when: datetime, who: Person, image: str, command: str,
        parent: str = "C:\\Windows\\explorer.exe", *, device: str | None = None,
        integrity: str = "Medium", **more: Any,
    ) -> Event:  # fmt: skip
        return self.add(
            when, SourceType.ENDPOINT, Surface.ENDPOINT, _windows(who), "process_create",
            target=("process", image), ok=None, device=device or who.device, image=image,
            command_line=command, parent_image=parent, integrity_level=integrity, **more,
        )  # fmt: skip

    def file(
        self, when: datetime, who: Person, path: str, action: str = "file_create", *,
        image: str = "C:\\Windows\\explorer.exe", device: str | None = None, **more: Any,
    ) -> Event:  # fmt: skip
        return self.add(
            when, SourceType.ENDPOINT, Surface.ENDPOINT, _windows(who), action,
            target=("file", path), ok=None, device=device or who.device, image=image, **more,
        )  # fmt: skip

    def connection(
        self, when: datetime, who: Person, to: str, image: str, *, port: int = 443,
        device: str | None = None, **more: Any,
    ) -> Event:  # fmt: skip
        return self.add(
            when, SourceType.ENDPOINT, Surface.ENDPOINT, _windows(who), "network_connection",
            target=("network_endpoint", f"{to}:{port}"), ok=None, ip=who.ip,
            device=device or who.device, image=image, destination_ip=to,
            destination_port=str(port), protocol="tcp", **more,
        )  # fmt: skip

    def installed(
        self, when: datetime, who: Person, product: str, publisher: str, **more: Any
    ) -> Event:
        more.setdefault("device", who.device)
        return self.add(
            when, SourceType.ENDPOINT, Surface.ENDPOINT, _windows(who), "software_installed",
            target=("software", product), publisher=publisher, **more,
        )  # fmt: skip

    # Web proxy: Squid with the request size -------------------------------------------------------
    def web(
        self, when: datetime, who: Person, url: str, method: str = "get", *,
        received: int = 24_000, sent: int = 900, kind: str = "text/html", **more: Any,
    ) -> Event:  # fmt: skip
        domain = url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        actor = Actor(id=who.login, type=ActorType.UNKNOWN, name=who.login)
        more.setdefault("ip", who.ip)
        return self.add(
            when, SourceType.PROXY, Surface.NETWORK, actor, method,
            target=("host" if method == "connect" else "url", url), domain=domain,
            bytes=received, bytes_sent=sent, content_type=None if method == "connect" else kind,
            status=200, **more,
        )  # fmt: skip

    # Cloud: CloudTrail ----------------------------------------------------------------------------
    def cloud(
        self, when: datetime, who: Person, action: str, target: tuple[str, str], *,
        key: str | None = None, **more: Any,
    ) -> Event:  # fmt: skip
        more.setdefault("ip", who.office)
        return self.add(
            when, SourceType.CLOUD_AUDIT, Surface.CLOUD, who.aws, action, target=target,
            access_key_id=key, **more,
        )  # fmt: skip

    # SaaS, hypervisor, AI, build, HR and help desk ------------------------------------------------
    def saas(
        self, when: datetime, actor: Actor, action: str, target: tuple[str, str], **more: Any
    ) -> Event:
        return self.add(
            when, SourceType.SAAS_AUDIT, Surface.SAAS, actor, action, target=target, **more
        )

    def hypervisor(
        self, when: datetime, login: str, action: str, asset: str, *,
        target: tuple[str, str] | None = None, **more: Any,
    ) -> Event:  # fmt: skip
        return self.add(
            when, SourceType.HYPERVISOR, Surface.HYPERVISOR,
            Actor(id=login, type=ActorType.UNKNOWN, name=login), action,
            target=target or ("host", asset), device=asset, **more,
        )  # fmt: skip

    def prompt(
        self, when: datetime, who: Person, text: str, tokens: int, *, app: str = "ops-copilot",
        **more: Any,
    ) -> Event:  # fmt: skip
        """The prompt goes through the same redaction as a real one: only the result is kept."""
        kind = ActorType.AI_AGENT if who.kind is ActorType.MACHINE else who.kind
        more.setdefault("ip", who.ip)
        return self.add(
            when, SourceType.AI_PLATFORM, Surface.AI,
            Actor(id=who.email, type=kind, name=who.email), "ai_prompt",
            target=("assistant", app), prompt_snippet=snippet(text),
            prompt_topics=",".join(topics(text)) or None,
            prompt_hash=f"{self.rng.getrandbits(256):064x}", tokens=tokens, **more,
        )  # fmt: skip

    def build(self, when: datetime, actor: str, action: str, package: str, **more: Any) -> Event:
        return self.add(
            when, SourceType.BUILD, Surface.BUILD,
            Actor(id=actor, type=ActorType.MACHINE, name=actor), action,
            target=("package", package), **more,
        )  # fmt: skip

    def registered(
        self, when: datetime, reference: str, name: str, *, kind: str = "candidate",
        country: str = "DE", attack: bool = False, **fingerprints: Any,
    ) -> Event:  # fmt: skip
        """Somebody applied or was hired: a row in the list of people, and the event of it."""
        self.people.append(
            {
                "reference": reference,
                "name": name,
                "kind": kind,
                "claimed_country": country,
                **fingerprints,
            }
        )
        return self.add(
            when, SourceType.HR, Surface.HUMAN,
            Actor(id="hr-system", type=ActorType.MACHINE, name="hr-system"), "person_registered",
            target=("person", reference), attack=attack, **fingerprints,
        )  # fmt: skip

    def helpdesk(
        self, when: datetime, agent: Person, action: str, account: Person, ticket: str, **more: Any
    ) -> Event:
        return self.add(
            when, SourceType.HELPDESK, Surface.HUMAN, agent.saas, action,
            target=("user", account.email), ip=agent.ip, ticket=ticket, **more,
        )  # fmt: skip

    # A working day --------------------------------------------------------------------------------
    def working_day(self, who: Person, day: int) -> None:
        """What a person's day leaves in the logs: a sign-in or two, some browsing, the usual
        programs, a document saved and shared."""
        rng = self.rng
        begin = self.at(day, "07:20") + timedelta(minutes=rng.randrange(80))
        session = f"idx-{who.login}-{day}"
        self.login(begin, who, session=session)
        if rng.random() < 0.6:  # the session is still good after lunch, for another app
            self.idp(
                begin + timedelta(hours=5, minutes=rng.randrange(40)), who,
                "user_authentication_sso", device=who.device, session=session,
                target=("AppInstance", rng.choice(("Mail", "CRM", "Wiki"))),
            )  # fmt: skip
        for _ in range(2):
            self.process(
                begin + timedelta(minutes=rng.randrange(5, 400)), who, *rng.choice(_PROGRAMS)
            )
        for _ in range(4):
            url, kind = rng.choice(_SITES)
            self.web(
                begin + timedelta(minutes=rng.randrange(5, 500)), who, url, kind=kind,
                received=rng.randrange(4_000, 900_000), sent=rng.randrange(500, 4_000),
            )  # fmt: skip
        saved = begin + timedelta(minutes=rng.randrange(60, 480))
        name = rng.choice(("minutes", "budget", "offer", "plan", "report"))
        self.file(
            saved, who, f"C:\\Users\\{who.login}\\Documents\\{name}-{day}.docx",
            image="C:\\Program Files\\Microsoft Office\\WINWORD.EXE",
        )  # fmt: skip
        self.web(
            saved + timedelta(minutes=6), who, f"https://files.{DOMAIN}/upload", "post",
            sent=rng.randrange(40, 4_000) * KB, received=700, kind="application/json",
        )  # fmt: skip

    def working_week(self, people: list[Person], days: range = range(5)) -> None:
        for day in days:
            for who in people:
                self.working_day(who, day)

    # The result ----------------------------------------------------------------------------------
    def result(self, people: list[Person], expected: dict[str, Any], **more: Any) -> ScenarioResult:
        return ScenarioResult(
            identities=[self.identity(p) for p in people] + more.pop("identities", []),
            attack_events=self.attack,
            benign_events=self.benign,
            expected=expected,
            people=self.people,
            **more,
        )

    def identity(self, who: Person, **more: Any) -> Identity:
        machine = who.kind is not ActorType.HUMAN
        return Identity(
            id=self._ident(who.login),
            source="idp",
            external_id=who.email,
            name=who.login if machine else who.name,
            identity_class=IdentityClass.MACHINE if machine else IdentityClass.HUMAN,
            owner="it-ops",
            raw_attributes={"email": who.email},
            synthetic=True,
            account_created=self.start - timedelta(days=700),
            last_login=self.start + timedelta(days=4, hours=8),
            **more,
        )

    def _ident(self, login: str) -> str:
        """The same id each time it is asked for."""
        known = self.__dict__.setdefault("_known", {})
        if login not in known:
            known[login] = self._next()
        return str(known[login])

    def role(self, who: Person, role: str) -> RoleGrant:
        return RoleGrant(
            id=self._next(),
            identity_id=self._ident(who.login),
            role=role,
            granted_at=self.start - timedelta(days=400),
            synthetic=True,
        )

    def planned(self, value: str, begins: datetime, hours: float, **more: Any) -> ListEntry:
        return ListEntry(value.lower(), None, begins, begins + timedelta(hours=hours), **more)


def _windows(who: Person) -> Actor:
    return Actor(id=who.windows, type=ActorType.UNKNOWN, name=who.windows)


_OFFICE = "C:\\Program Files\\Microsoft Office\\"
_PROGRAMS = (
    (f"{_OFFICE}EXCEL.EXE", "EXCEL.EXE /dde"),
    (f"{_OFFICE}WINWORD.EXE", "WINWORD.EXE /n"),
    (f"{_OFFICE}OUTLOOK.EXE", "OUTLOOK.EXE -recycle"),
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe"),
    ("C:\\Windows\\System32\\notepad.exe", "notepad.exe C:\\Temp\\notes.txt"),
)
_SITES = (
    (f"https://intranet.{DOMAIN}/news", "text/html"),
    (f"https://wiki.{DOMAIN}/page/onboarding", "text/html"),
    ("https://news.example/today", "text/html"),
    ("https://travel.example/booking", "text/html"),
    ("https://docs.vendor.example/manual.pdf", "application/pdf"),
    ("https://search.example/?q=meeting+room", "text/html"),
)
