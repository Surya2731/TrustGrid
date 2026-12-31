"""A complete, current demo estate (synthetic only).

`generate()` gives identities, permissions and events dated to a fixed week in March, so that tests
never depend on the clock. A demo needs the opposite: every check should have something to show,
and "unused for 60 days" should be judged against today. This module

  * moves the generated week so that it ends at `now`;
  * adds what the generator does not make: administrator roles (some standing, some time-bound,
    some never used), MFA methods of every strength, keys of every age, and the shared accounts of
    IDN-08 (generic names, a person on 6 devices in a day, a machine that fans out on purpose);
  * adds an HR roster (IDN-12): people who left and still have an enabled account, people who left
    and were switched off, accounts no roster record names, and one leaver who signed in after
    leaving;
  * adds the groups, group roles and role permissions of IDN-10: department groups, one group in
    another, a circle of two groups, a role that carries a policy-writing permission (so a whole
    team can escalate to administrator), contractors who reach it through a help-desk group, and
    a build account with such a permission directly;
  * adds the integration inventory of TRM-01: about twenty apps, OAuth grants and API keys from
    Google, Microsoft, Slack and GitHub, with the scopes they really use: one with no owner and a
    whole mailbox, one that has not been used for 200 days, read-only ones, one owned by the
    person who left, one with a scope no one recognises, one that is switched off, and more
    generated ones in the larger estates;
  * sends the vendor log files in through collectors (TEL-17), some of them in trouble on purpose;
  * can load three organizations and one login per role (`python -m trustgrid.datagen demo`).

Everything is flagged `synthetic=True`, so the purge removes it all. Nothing here is a real person.
"""

import hashlib
import random
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from trustgrid.auth.users import create_user
from trustgrid.core.config import Settings
from trustgrid.datagen.demo_access import load_demo_access
from trustgrid.datagen.demo_collectors import load_demo_collectors
from trustgrid.datagen.demo_exposure import load_demo_exposure
from trustgrid.datagen.demo_incidents import assign_demo_incidents, load_demo_incidents
from trustgrid.datagen.demo_logs import ATTACK_SOURCES, DemoLogFile, build_demo_logs
from trustgrid.datagen.demo_response import load_demo_response
from trustgrid.datagen.demo_stories import STORIES, Story
from trustgrid.datagen.demo_supply import load_demo_supply
from trustgrid.datagen.generator import END, Dataset, generate
from trustgrid.datagen.loader import load_into_database
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.repositories import (
    CredentialRepository,
    HrRepository,
    IntegrationRepository,
    LinkRepository,
    MfaRepository,
    RoleRepository,
)
from trustgrid.db.sso_repository import SsoAccountRepository
from trustgrid.db.tenancy import scope_session
from trustgrid.ingest.event_service import EventIngestService
from trustgrid.schemas.credential import Credential, CredentialType
from trustgrid.schemas.event import Actor, ActorType, Event, Outcome, SourceType, Surface
from trustgrid.schemas.identity import Identity, IdentityClass
from trustgrid.schemas.mfa import MfaMethod
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID, Organization
from trustgrid.schemas.permission import PermissionGrant
from trustgrid.schemas.role import RoleGrant
from trustgrid.schemas.user import Role
from trustgrid.trustmap.scopes import normalize_scope

DEMO_PASSWORD = "Demo-Passw0rd!2026"  # noqa: S105 # nosec B105 - a published demo login, synthetic only
DEMO_CUSTOMERS = (
    ("Northwind Traders", "customer@northwind.demo", 43),
    ("Contoso Health", "customer@contoso.demo", 44),
)
DEMO_ENTERPRISES = (  # who runs each of those organizations
    ("Northwind Traders", "admin@northwind.demo"),
    ("Contoso Health", "admin@contoso.demo"),
)
DEMO_STAFF = (
    ("admin@demo.test", Role.ADMIN),
    ("analyst@demo.test", Role.ANALYST),
    ("viewer@demo.test", Role.VIEWER),
    ("auditor@demo.test", Role.AUDITOR),
)
# Signs in through a provider, which the demo does not have: it is there to be seen under Users.
DEMO_SSO = ("dana.reed@demo.test", Role.ANALYST)


@dataclass(frozen=True)
class DemoData:
    dataset: Dataset
    roles: list[RoleGrant]
    mfa: list[MfaMethod]
    credentials: list[Credential]
    roster: list[dict[str, Any]] = field(default_factory=list)  # HR records, as the importer reads
    links: list[dict[str, Any]] = field(default_factory=list)  # privilege graph edges (IDN-10)
    integrations: list[dict[str, Any]] = field(default_factory=list)  # apps and keys (TRM-01)
    logs: list[DemoLogFile] = field(default_factory=list)  # vendor-format log files (TEL-02)


def _shifted(dataset: Dataset, delta: timedelta) -> Dataset:
    """The dataset with every time moved by `delta`."""

    def move(value: datetime | None) -> datetime | None:
        return None if value is None else value + delta

    identities = [
        i.model_copy(update={"last_login": move(i.last_login), "created_at": move(i.created_at)})
        for i in dataset.identities
    ]
    events = [e.model_copy(update={"ts": e.ts + delta}) for e in dataset.events]
    grants = [
        g.model_copy(update={"granted_at": move(g.granted_at), "last_used": move(g.last_used)})
        for g in dataset.grants
    ]
    return replace(dataset, identities=identities, events=events, grants=grants)


class _Ids:
    def __init__(self, rng: random.Random) -> None:
        self._rng = rng

    def next(self) -> str:
        return str(UUID(int=self._rng.getrandbits(128), version=4))


def _persona(
    ids: _Ids,
    now: datetime,
    external_id: str,
    name: str,
    *,
    cls: IdentityClass = IdentityClass.HUMAN,
    enabled: bool = True,
    attributes: dict[str, object] | None = None,
) -> Identity:
    return Identity(
        id=ids.next(),
        source="idp",
        external_id=external_id,
        name=name,
        identity_class=cls,
        enabled=enabled,
        last_login=now - timedelta(hours=3),
        owner="it-ops",
        raw_attributes={"department": "it", **(attributes or {})},
        synthetic=True,
        created_at=now - timedelta(days=700),
    )


def _logins(
    ids: _Ids,
    now: datetime,
    who: Identity,
    devices: int,
    *,
    actor_type: ActorType = ActorType.HUMAN,
    spread_hours: int = 10,
) -> list[Event]:
    """Successful interactive sign-ins from `devices` different devices, all within a day."""
    first = now - timedelta(hours=spread_hours + 4)
    step = timedelta(hours=spread_hours) / max(devices, 1)
    return [
        Event(
            id=ids.next(),
            ts=first + step * n,
            source_type=SourceType.IDP,
            source_id="idp-01",
            surface=Surface.IDENTITY,
            actor=Actor(id=who.external_id, type=actor_type, name=who.name),
            action="login",
            outcome=Outcome.SUCCESS,
            src_ip=f"10.9.{n}.{10 + n}",
            device_id=f"dev-{who.external_id.split('@')[0][:10]}-{n:02d}",
            synthetic=True,
        )
        for n in range(devices)
    ]


def _shared_accounts(
    ids: _Ids, now: datetime
) -> tuple[list[Identity], list[Event], dict[str, str]]:
    """The accounts IDN-08 is built to find, and the ones it must leave alone.
    Returns the identities, their sign-ins, and which have an administrator role."""
    admin = _persona(ids, now, "admin", "admin")
    ops = _persona(ids, now, "shared-ops", "shared-ops")
    desk = _persona(ids, now, "frontdesk", "Front Desk Team")
    guest = _persona(ids, now, "guest", "guest", enabled=False)
    maya = _persona(ids, now, "maya.patel@example.test", "Maya Patel")
    liam = _persona(
        ids, now, "liam.brooks@example.test", "Liam Brooks", attributes={"adminCount": 1}
    )
    noah = _persona(ids, now, "noah.kim@example.test", "Noah Kim")
    farm = _persona(ids, now, "build-farm", "build-farm", cls=IdentityClass.MACHINE)
    people = [admin, ops, desk, guest, maya, liam, noah, farm]
    events = [
        *_logins(ids, now, ops, 3),
        *_logins(ids, now, maya, 6),  # the plan's example: 6 devices in a day flags
        *_logins(ids, now, liam, 8),
        *_logins(ids, now, noah, 4),  # a laptop, a phone, a desktop and a jump host is fine
        *_logins(ids, now, farm, 30, actor_type=ActorType.MACHINE),  # expected fan-out
    ]
    return people, events, {admin.id: "Global Administrator", liam.id: "Global Administrator"}


@dataclass
class _Critical:
    """One account that every check finds something on: the worst case the demo shows."""

    who: Identity
    events: list[Event]
    role: RoleGrant
    mfa: MfaMethod
    key: Credential
    grants: list[PermissionGrant]


def _critical_persona(ids: _Ids, now: datetime) -> _Critical:
    viktor = _persona(
        ids, now, "viktor.hale@example.test", "Viktor Hale", attributes={"adminCount": 1}
    )
    return _Critical(
        who=viktor,
        events=_logins(ids, now, viktor, 7),  # seven devices in a day, and privileged
        role=RoleGrant(
            id=ids.next(),
            identity_id=viktor.id,
            role="Global Administrator",
            granted_at=now - timedelta(days=620),
            usage_known=True,
            last_used=now - timedelta(days=3),
            synthetic=True,
        ),
        mfa=MfaMethod(id=ids.next(), identity_id=viktor.id, method="none", synthetic=True),
        key=Credential(
            id=ids.next(),
            identity_id=viktor.id,
            credential_id="demo-access_key-viktor",
            type="access_key",
            issued_at=now - timedelta(days=640),
            last_used=now - timedelta(days=2),
            usage_known=True,
            synthetic=True,
        ),
        grants=[
            PermissionGrant(
                id=ids.next(),
                identity_id=viktor.id,
                permission="*",
                scope="*",
                granted_at=now - timedelta(days=600),
                usage_known=True,
                synthetic=True,
            )
        ],
    )


def _roles(
    rng: random.Random,
    ids: _Ids,
    now: datetime,
    humans: list[Identity],
    persona_roles: dict[str, str],
) -> list[RoleGrant]:
    roles: list[RoleGrant] = []

    def grant(
        who: str,
        role: str,
        scope: str = "",
        *,
        expires: timedelta | None = None,
        used: timedelta | None = None,
        known: bool = True,
    ) -> None:
        roles.append(
            RoleGrant(
                id=ids.next(),
                identity_id=who,
                role=role,
                scope=scope,
                granted_at=now - timedelta(days=rng.randint(100, 800)),
                expires_at=None if expires is None else now + expires,
                last_used=None if used is None else now - used,
                usage_known=known,
                synthetic=True,
            )
        )

    for who, role in persona_roles.items():
        grant(who, role, used=timedelta(days=1))
    pool = [h for h in humans if h.enabled]
    admins = pool[:9]
    day = timedelta
    plan: list[tuple[str, str, timedelta | None, timedelta | None]] = [
        ("Global Administrator", "", None, day(days=2)),  # standing, in use
        ("Global Administrator", "", None, day(days=5)),
        ("Global Administrator", "", None, None),  # standing and never used
        ("Owner", "subscription/prod", None, day(days=40)),
        ("Owner", "subscription/prod", None, None),  # standing, never used
        ("Privileged Role Administrator", "", day(days=3), day(days=1)),  # time-bound: fine
        ("User Access Administrator", "", day(days=300), day(days=9)),  # expires too far away
        ("Security Administrator", "", day(days=-5), day(days=30)),  # already expired
        ("Contributor", "subscription/dev", None, day(days=3)),
    ]
    for person, (role, scope, expires, used) in zip(admins, plan, strict=False):
        grant(person.id, role, scope, expires=expires, used=used)
    for person in pool[9:]:
        if rng.random() < 0.55:
            grant(
                person.id,
                rng.choice(("Reader", "Contributor", "Billing Reader")),
                "",
                used=timedelta(days=rng.randint(0, 50)),
            )
    return roles


def _mfa(
    rng: random.Random, ids: _Ids, humans: list[Identity], admin_ids: set[str]
) -> list[MfaMethod]:
    methods: list[MfaMethod] = []

    def add(who: str, *kinds: str) -> None:
        methods.extend(
            MfaMethod(id=ids.next(), identity_id=who, method=k, synthetic=True) for k in kinds
        )

    admin_cycle = [("fido2",), ("totp",), ("none",), ("fido2", "totp"), ("sms",)]
    for n, who in enumerate(sorted(admin_ids)):
        add(who, *admin_cycle[n % len(admin_cycle)])
    for person in humans:
        if not person.enabled or person.id in admin_ids:
            continue
        roll = rng.random()
        if roll < 0.08:
            continue  # the source says nothing: unknown, never a finding
        if roll < 0.40:
            add(person.id, "totp")
        elif roll < 0.58:
            add(person.id, "fido2", "totp")
        elif roll < 0.72:
            add(person.id, "push")
        elif roll < 0.84:
            add(person.id, "sms")
        elif roll < 0.88:
            add(person.id, "passkey")
        else:
            add(person.id, "none")
    return methods


def _credentials(
    rng: random.Random,
    ids: _Ids,
    now: datetime,
    identities: list[Identity],
    admin_ids: set[str],
) -> list[Credential]:
    found: list[Credential] = []
    counter = 0

    def add(
        who: str, kind: CredentialType, age: int, *, used: int | None, known: bool = True
    ) -> None:
        nonlocal counter
        counter += 1
        found.append(
            Credential(
                id=ids.next(),
                identity_id=who,
                credential_id=f"demo-{kind}-{counter:04d}",
                type=kind,
                issued_at=now - timedelta(days=age),
                last_used=None if used is None else now - timedelta(days=used),
                usage_known=known,
                synthetic=True,
            )
        )

    for who in sorted(admin_ids)[:4]:
        add(
            who, "access_key", rng.randint(100, 260), used=rng.randint(0, 20)
        )  # privileged: over 90
    for person in identities:
        if person.identity_class is IdentityClass.MACHINE:
            age = rng.choice((12, 40, 75, 110, 200, 330, 420))
            add(
                person.id,
                "access_key",
                age,
                used=None if rng.random() < 0.2 else rng.randint(0, 30),
            )
            if rng.random() < 0.3:
                add(person.id, "certificate", rng.randint(30, 500), used=rng.randint(0, 10))
        elif person.identity_class is IdentityClass.AI_AGENT:
            add(person.id, "api_key", rng.randint(5, 150), used=rng.randint(0, 5))
        elif person.identity_class is IdentityClass.SHADOW:
            add(person.id, "token", rng.randint(150, 600), used=None, known=False)
        elif person.identity_class is IdentityClass.HUMAN and rng.random() < 0.25:
            add(
                person.id,
                rng.choice(("ssh_key", "access_key")),
                rng.randint(10, 400),
                used=rng.randint(0, 60),
            )
    return _fingerprinted(found, identities)


def _hash(text: str) -> str:
    """The fingerprint of a made-up secret: a sha256, as a real export would hold."""
    return hashlib.sha256(text.encode()).hexdigest()


def _fingerprinted(found: list[Credential], identities: list[Identity]) -> list[Credential]:
    """Give every credential a fingerprint and most an environment (IDN-15). Each is unique except
    three planted cases among the machine accounts, taken in name order so the demo is the same
    every time: one key in production and staging, one in production and dev, and one shared by
    two accounts in different systems with no environment recorded."""
    machines = sorted(
        (i for i in identities if i.identity_class is IdentityClass.MACHINE),
        key=lambda i: (i.source, i.external_id),
    )
    planted: dict[str, tuple[str, str | None]] = {}
    for number, (pair, environments) in enumerate(
        (
            (machines[0:2], ("production", "staging")),
            (machines[2:4], ("production", "dev")),
            (machines[4:6], (None, None)),
        ),
        1,
    ):
        for machine, environment in zip(pair, environments, strict=False):
            planted[machine.id] = (_hash(f"demo-shared-secret-{number}"), environment)
    first_key: set[str] = set()
    result: list[Credential] = []
    for n, credential in enumerate(found):
        change: dict[str, Any] = {
            "fingerprint": _hash(f"demo-secret-{credential.credential_id}"),
            "environment": ("production", "staging", "dev", None)[n % 4],
        }
        if credential.identity_id in planted and credential.identity_id not in first_key:
            first_key.add(credential.identity_id)
            change["fingerprint"], change["environment"] = planted[credential.identity_id]
            change["active"] = True
        result.append(credential.model_copy(update=change))
    return result


def _link(
    kind: str, from_type: str, from_ref: str, to_ref: str, identity: Identity | None = None
) -> dict[str, Any]:
    """One edge as the repository stores it. An identity member is keyed by its id."""
    return {
        "kind": kind,
        "from_type": from_type,
        "identity_id": None if identity is None else identity.id,
        "from_key": from_ref.strip().casefold() if identity is None else identity.id,
        "from_ref": from_ref,
        "to_key": to_ref.strip().casefold(),
        "to_ref": to_ref,
    }


# department -> the group its people are in
_DEPARTMENT_GROUPS = {"it": "Platform Ops", "eng": "Engineering", "finance": "Finance Team"}


def _deployer_persona(ids: _Ids, now: datetime) -> tuple[Identity, PermissionGrant]:
    """A build account that can attach policies itself: two steps from administrator access."""
    who = _persona(ids, now, "ci-deployer", "ci-deployer", cls=IdentityClass.MACHINE, attributes={})
    grant = PermissionGrant(
        id=ids.next(),
        identity_id=who.id,
        permission="iam:AttachRolePolicy",
        granted_at=now - timedelta(days=300),
        last_used=now - timedelta(days=2),
        usage_known=True,
        synthetic=True,
    )
    return who, grant


def _access_links(rng: random.Random, identities: list[Identity]) -> list[dict[str, Any]]:
    """Groups, nesting, group roles and role permissions for the people among `identities`.

    Platform Ops holds a role that can write policies, so everyone in it (and in groups nested in
    it) is a few steps from administrator access. Contractors are in Help Desk, whose role can
    create login profiles. Project A and Project B are members of each other (a real mess that
    the search must survive). Engineering's role carries nothing dangerous."""
    links = [
        _link("member_of", "group", "Help Desk", "All Staff"),
        _link("member_of", "group", "Contractors", "Help Desk"),
        _link("member_of", "group", "Platform Ops", "Engineering"),
        _link("member_of", "group", "Project A", "Project B"),
        _link("member_of", "group", "Project B", "Project A"),
        _link("member_of", "group", "Project B", "Platform Ops"),
        _link("has_role", "group", "Platform Ops", "Infrastructure Operator"),
        _link("has_role", "group", "Help Desk", "Support Operator"),
        _link("has_role", "group", "Engineering", "Developer"),
        _link("grants", "role", "Infrastructure Operator", "iam:PutRolePolicy"),
        _link("grants", "role", "Support Operator", "iam:CreateLoginProfile"),
        _link("grants", "role", "Developer", "ec2:RunInstances"),
        _link("grants", "role", "Developer", "s3:GetObject"),
    ]
    people = sorted(
        (i for i in identities if i.identity_class is IdentityClass.HUMAN and "@" in i.external_id),
        key=lambda i: i.id,
    )
    plain = [p for p in people if p.raw_attributes.get("department") not in _DEPARTMENT_GROUPS]
    rng.shuffle(plain)
    contractors, projects = plain[:4], plain[4:7]
    in_group = {p.id for p in [*contractors, *projects]}
    for person in people:
        if person.id in in_group:
            continue
        group = _DEPARTMENT_GROUPS.get(str(person.raw_attributes.get("department")), "All Staff")
        links.append(_member(person, group))
    links += [_member(p, "Contractors") for p in contractors]
    links += [_member(p, "Project A") for p in projects]
    return links


def _member(person: Identity, group: str) -> dict[str, Any]:
    return _link("member_of", "identity", person.external_id, group, person)


_G = "https://www.googleapis.com/auth/"
# vendor, name, kind, source, scopes, days since last used (None: never used; -1: use not
# reported), owner (a word: "person", "none" or "leaver"), granted by, days since it was granted
_APPS: tuple[tuple[str, str, str, str, tuple[str, ...], int | None, str, str, int], ...] = (
    (
        "Zoom",
        "Zoom Calendar Sync",
        "oauth_app",
        "google_workspace",
        ("openid", _G + "userinfo.email", _G + "calendar.readonly"),
        2,
        "person",
        "admin",
        410,
    ),
    (
        "SendBridge",
        "SendBridge Mailer",
        "oauth_app",
        "google_workspace",
        ("https://mail.google.com/", _G + "drive"),
        200,
        "none",
        "admin",
        900,
    ),
    (
        "Calendly",
        "Calendly Scheduling",
        "oauth_app",
        "google_workspace",
        ("openid", _G + "calendar.readonly"),
        1,
        "person",
        "admin",
        300,
    ),
    (
        "DocuSign",
        "DocuSign Connect",
        "oauth_app",
        "google_workspace",
        (_G + "drive.file", _G + "userinfo.email"),
        12,
        "person",
        "admin",
        520,
    ),
    (
        "Notion",
        "Notion Connector",
        "oauth_app",
        "entra",
        ("User.Read", "Files.ReadWrite.All", "offline_access"),
        3,
        "person",
        "admin",
        260,
    ),
    (
        "Zapier",
        "Zapier Automations",
        "oauth_app",
        "entra",
        ("Mail.ReadWrite", "Files.ReadWrite.All", "offline_access"),
        1,
        "person",
        "admin",
        700,
    ),
    (
        "Okta",
        "Okta SCIM Provisioning",
        "service_principal",
        "entra",
        ("Directory.ReadWrite.All", "User.ReadWrite.All"),
        0,
        "leaver",
        "dana.whitfield@example.test",
        1100,
    ),
    (
        "Dropbox",
        "Dropbox Sync",
        "oauth_app",
        "entra",
        ("Files.Read.All", "User.Read"),
        140,
        "person",
        "admin",
        800,
    ),
    (
        "Miro",
        "Miro Boards",
        "oauth_app",
        "entra",
        ("User.Read", "Files.Read.All"),
        9,
        "person",
        "admin",
        200,
    ),
    (
        "Loom",
        "Loom Recorder",
        "oauth_app",
        "entra",
        ("openid", "User.Read"),
        None,
        "person",
        "admin",
        365,
    ),
    (
        "Salesforce",
        "Salesforce Connected App",
        "oauth_app",
        "salesforce",
        ("api", "refresh_token", "full"),
        1,
        "person",
        "dana.whitfield@example.test",
        950,
    ),
    (
        "HubSpot",
        "HubSpot CRM",
        "oauth_app",
        "slack",
        ("contacts.readwrite", "tickets:read"),
        4,
        "person",
        "admin",
        330,
    ),
    (
        "PagerDuty",
        "PagerDuty Alerts",
        "oauth_app",
        "slack",
        ("chat:write", "channels:read"),
        0,
        "person",
        "admin",
        600,
    ),
    (
        "Intercom",
        "Intercom Support",
        "oauth_app",
        "slack",
        ("users:read", "chat:write"),
        6,
        "none",
        "admin",
        450,
    ),
    (
        "Asana",
        "Asana Tasks",
        "oauth_app",
        "slack",
        ("identity.basic", "x-asana-custom-7"),
        20,
        "person",
        "admin",
        280,
    ),
    (
        "GitHub",
        "GitHub Actions Deploy Key",
        "api_key",
        "github",
        ("repo", "workflow"),
        1,
        "person",
        "dana.whitfield@example.test",
        640,
    ),
    (
        "GitHub",
        "Release Bot",
        "api_key",
        "github",
        ("repo", "write:packages"),
        None,
        "none",
        "admin",
        1000,
    ),
    (
        "Datadog",
        "Datadog Monitoring",
        "oauth_app",
        "github",
        ("read:user", "read:org"),
        0,
        "person",
        "admin",
        500,
    ),
    (
        "Terraform",
        "Terraform Cloud",
        "service_principal",
        "google_workspace",
        (_G + "cloud-platform",),
        3,
        "person",
        "admin",
        380,
    ),
    (
        "Stripe",
        "Stripe Reporting Key",
        "api_key",
        "github",
        ("read_write",),
        15,
        "person",
        "admin",
        410,
    ),
    (
        "Snowflake",
        "Snowflake Loader",
        "service_principal",
        "entra",
        ("session:role-any",),
        2,
        "person",
        "admin",
        220,
    ),
    ("Mailgun", "Mailgun Webhook", "webhook", "github", (), -1, "none", "admin", 150),
    (
        "Figma",
        "Figma Plugin",
        "oauth_app",
        "google_workspace",
        ("openid", _G + "userinfo.profile"),
        30,
        "person",
        "admin",
        90,
    ),
    ("ExpenseBot", "ExpenseBot", "oauth_app", "entra", ("Mail.Send",), 260, "person", "admin", 700),
)
# scope packs for the generated apps of the larger estates, and the vendors they are named after
_PACKS: tuple[tuple[str, ...], ...] = (
    ("openid", "User.Read"),
    ("User.Read", "Mail.Read"),
    ("Files.Read.All", "offline_access"),
    ("chat:write", "channels:read"),
    ("read:user", "repo"),
    ("api", "refresh_token"),
    (_G + "calendar.readonly", _G + "userinfo.email"),
    ("Mail.ReadWrite", "Files.ReadWrite.All"),
    ("admin:org",),
)
# which app can create which (by name): a provisioning tool that can add apps reaches what they do
_CREATES: dict[str, tuple[str, ...]] = {
    "Okta SCIM Provisioning": ("Zapier Automations", "Notion Connector", "Snowflake Loader"),
    "Terraform Cloud": ("Zoom Calendar Sync", "SendBridge Mailer", "GitHub Actions Deploy Key"),
    "GitHub Actions Deploy Key": ("Release Bot",),
}
_VENDORS = (
    "Acme", "Bolt", "Cirrus", "Delta", "Ember", "Fjord", "Garnet", "Harbor", "Ion", "Juniper",
    "Kestrel", "Lumen", "Mosaic", "Nimbus", "Orbit", "Pylon",
)  # fmt: skip


def _observed(scopes: tuple[str, ...], used: int | None, n: int) -> list[str] | None:
    """The scopes an app was seen using. Not reported when use is not; none when it was never
    used; every third app is seen using only what it reads, so the write access it holds is more
    than it needs (TRM-04)."""
    if used is not None and used < 0:
        return None
    if used is None:
        return []
    if n % 3 != 0:
        return list(scopes)
    return [s for s in scopes if (a := normalize_scope(s).access) is None or a == "read"]


def _authorisers(people: list[str], n: int, *, big: bool) -> list[str]:
    """The accounts that authorised an app: a few people, the same ones every time."""
    if not people:
        return []
    r = random.Random(n)  # noqa: S311 # nosec B311 - reproducible demo data
    return sorted(r.sample(people, min(len(people), r.randrange(1, 9 if big else 5))))


def _integrations(
    rng: random.Random, identities: list[Identity], now: datetime, *, big: bool
) -> list[dict[str, Any]]:
    """The apps, OAuth grants and API keys of an estate. Owners are people in `identities`
    (the person who left owns one app, so ownership checks have something to find)."""
    people = sorted(
        (
            i.external_id
            for i in identities
            if i.identity_class is IdentityClass.HUMAN and "@" in i.external_id
        ),
    )
    leaver = "dana.whitfield@example.test"

    def row(
        vendor: str, name: str, kind: str, source: str, scopes: tuple[str, ...],
        used: int | None, owner: str, granter: str, granted: int, n: int,
    ) -> dict[str, Any]:  # fmt: skip
        who = (
            None
            if owner == "none"
            else leaver
            if owner == "leaver"
            else people[rng.randrange(len(people))]
            if people
            else None
        )
        return {
            "source": source,
            "external_id": f"{vendor.lower()}-{n:03d}",
            "vendor": vendor,
            "name": name,
            "kind": kind,
            "owner": who,
            "granted_by": granter,
            "granted_at": now - timedelta(days=granted, hours=rng.randrange(24)),
            "last_used": None
            if used is None or used < 0
            else now - timedelta(days=used, hours=rng.randrange(1, 12)),
            "usage_known": used is None or used >= 0,
            "enabled": name != "Dropbox Sync",
            "scopes": list(scopes),
            "used_scopes": _observed(scopes, used, n),
            "users": _authorisers(people, n, big=n > len(_APPS)),
            "can_create": [],
        }

    items = [row(*app, n=n) for n, app in enumerate(_APPS, 1)]
    by_name = {i["name"]: i for i in items}
    for creator, created in _CREATES.items():
        if creator in by_name:
            by_name[creator]["can_create"] = [
                f"{by_name[c]['source']}:{by_name[c]['external_id']}"
                for c in created
                if c in by_name
            ]
    if big:
        for n in range(len(_APPS) + 1, len(_APPS) + 41):
            vendor = rng.choice(_VENDORS)
            kind = rng.choice(("oauth_app", "oauth_app", "oauth_app", "api_key", "connector"))
            suffix = rng.choice(("Sync", "Insights", "Bot", "Export", "Link"))
            used = rng.choice((None, 0, 1, 3, 10, 40, 95, 130, 250))
            items.append(
                row(
                    vendor, f"{vendor} {suffix} {n}",
                    kind, rng.choice(("google_workspace", "entra", "slack", "github")),
                    rng.choice(_PACKS), used, rng.choice(("person", "person", "none")), "admin",
                    rng.randrange(30, 1200), n,
                )
            )  # fmt: skip
    return items


def _leaver_persona(ids: _Ids, now: datetime) -> Identity:
    """Someone who left three weeks ago, still has an administrator account, and signed in five
    days ago: the finding the HR roster exists for."""
    who = _persona(ids, now, "dana.whitfield@example.test", "Dana Whitfield")
    return who.model_copy(update={"last_login": now - timedelta(days=5)})


def _correlation_cases(ids: _Ids, now: datetime) -> tuple[list[Identity], list[dict[str, Any]]]:
    """People who have an account in more than one directory under different spellings (IDN-09):
    a first initial and a full name, a near spelling, and a name that two people share. Each has
    an HR record, so they do not show up as orphans."""

    def account(
        source: str,
        login: str,
        name: str,
        department: str,
        email: str | None,
        *,
        enabled: bool = True,
    ) -> Identity:
        attributes: dict[str, object] = {"department": department}
        if email:
            attributes["email"] = email
        return Identity(
            id=ids.next(),
            source=source,
            external_id=login,
            name=name,
            identity_class=IdentityClass.HUMAN,
            enabled=enabled,
            last_login=now - timedelta(days=2),
            owner="it-ops",
            raw_attributes=attributes,
            synthetic=True,
            created_at=now - timedelta(days=500),
        )

    found = [
        account(
            "idp", "jose.rivera@example.test", "Jose Rivera", "eng", "jose.rivera@example.test"
        ),
        account("cloud", "j.rivera", "j.rivera", "eng", None),
        account(
            "idp", "john.hartley@example.test", "John Hartley", "sales", "john.hartley@example.test"
        ),
        account(
            "saas", "jon.hartley@example.test", "Jon Hartley", "sales", "jon.hartley@example.test"
        ),
        account("idp", "elena.marchetti@example.test", "Elena Marchetti", "legal", None),
        account(
            "cloud", "emarchetti", "Elena M. Marchetti", "legal", "elena.marchetti@example.test"
        ),
        account(
            "saas", "elena.marchetti", "Elena Marchetti", "legal", "Elena.Marchetti@example.test"
        ),
        account("idp", "tomas.berg@example.test", "Tomas Berg", "eng", None),
        account("cloud", "tberg", "Tomas Berg", "eng", "tomas.berg@example.test", enabled=False),
        account("idp", "sam.lee@example.test", "Sam Lee", "it", "sam.lee@example.test"),
        account("idp", "sam.lee2@example.test", "Sam Lee", "finance", "sam.lee2@example.test"),
        account("saas", "sam.lee3@example.test", "Sam Lee", "it", "sam.lee3@example.test"),
    ]
    people = (
        ("Jose Rivera", "jose.rivera@example.test", "j.rivera", "eng"),
        ("John Hartley", "john.hartley@example.test", None, "sales"),
        ("Jon Hartley", "jon.hartley@example.test", None, "sales"),
        ("Elena Marchetti", "elena.marchetti@example.test", "emarchetti", "legal"),
        ("Tomas Berg", "tomas.berg@example.test", "tberg", "eng"),
        ("Sam Lee", "sam.lee@example.test", None, "it"),
        ("Sam Lee", "sam.lee2@example.test", None, "finance"),
        ("Sam Lee", "sam.lee3@example.test", None, "it"),
    )
    roster = [
        {
            "employee_id": f"E-{9000 + n}",
            "name": name,
            "email": email,
            "login": login,
            "status": "active",
            "start_date": now - timedelta(days=500),
            "end_date": None,
            "department": department,
        }
        for n, (name, email, login, department) in enumerate(people)
    ]
    return found, roster


def _end_of(day: datetime) -> datetime:
    """What the roster importer stores for a leaving date: the end of that day."""
    return day.replace(hour=23, minute=59, second=59, microsecond=0)


def _roster(
    rng: random.Random,
    now: datetime,
    identities: list[Identity],
    *,
    leavers: int,
    unmatched: int,
    named: dict[str, int | None],
) -> tuple[list[Identity], list[dict[str, Any]]]:
    """An HR roster for the people among `identities`, and the identities with a few sign-in
    times moved after their owner's last day. `named` maps the login of a hand-made persona to the
    days since they left, or None for someone still employed."""
    people = sorted(
        {
            i.external_id.lower(): i
            for i in identities
            # a shared login such as "admin" is not a person and has no HR record
            if i.identity_class is IdentityClass.HUMAN and "@" in i.external_id
        }.values(),
        key=lambda i: i.external_id,
    )
    pool = [i for i in people if i.enabled and i.external_id.lower() not in named]
    rng.shuffle(pool)
    gone = {i.external_id.lower(): rng.randint(4, 150) for i in pool[:leavers]}
    skipped = {i.external_id.lower() for i in pool[leavers : leavers + unmatched]}
    roster: list[dict[str, Any]] = []
    number = 1000
    updated = {i.external_id.lower(): i for i in identities}
    for person in people:
        login = person.external_id.lower()
        if login in skipped:
            continue
        number += 1
        days: int | None
        if login in named:
            days = named[login]
        elif login in gone:
            days = gone[login]
        elif not person.enabled:
            days = rng.randint(30, 400)  # switched off, as it should be
        else:
            days = None
        roster.append(
            {
                "employee_id": f"E-{number}",
                "name": person.name,
                "email": login,
                "status": "terminated" if days is not None else "active",
                "start_date": (person.created_at or now - timedelta(days=700))
                - timedelta(days=rng.randint(0, 200)),
                "end_date": None if days is None else _end_of(now - timedelta(days=days)),
                "department": person.raw_attributes.get("department"),
            }
        )
    # Most leavers' accounts are simply forgotten: the last sign-in was before they left. Two were
    # used after their last day, which is worse than just having an account.
    for number, login in enumerate(sorted(gone)):
        who = updated[login]
        left = now - timedelta(days=gone[login])
        last = (
            now - timedelta(days=max(1, gone[login] // 3))
            if number < 2
            else left - timedelta(days=rng.randint(1, 20))
        )
        updated[login] = who.model_copy(update={"last_login": last})
    by_id = {u.id: u for u in updated.values()}
    return [by_id.get(i.id, i) for i in identities], roster


def build_demo(
    seed: int, now: datetime, *, profile: str = "medium", scenario: str | None = "SC-01"
) -> DemoData:
    """The demo estate for `seed`, dated so that it ends at `now`. Same inputs, same result."""
    base = _shifted(generate(seed=seed, profile=profile, scenario=scenario), now - END)
    rng = random.Random(f"{seed}-demo")  # noqa: S311 # nosec B311 - reproducible demo data
    ids = _Ids(rng)
    people, extra_events, persona_roles = _shared_accounts(ids, now)
    dana = _leaver_persona(ids, now)
    persona_roles[dana.id] = "Global Administrator"
    identities = [*base.identities, *people, dana]
    events = sorted([*base.events, *extra_events], key=lambda e: (e.ts, e.id))
    humans = [i for i in base.identities if i.identity_class is IdentityClass.HUMAN]
    roles = _roles(rng, ids, now, humans, persona_roles)
    admin_ids = {r.identity_id for r in roles if "Administrator" in r.role or r.role == "Owner"}
    mfa = _mfa(rng, ids, [*humans, *people[:4], *people[4:7]], admin_ids)
    credentials = _credentials(rng, ids, now, identities, admin_ids)
    worst = _critical_persona(ids, now)
    identities.append(worst.who)
    deployer, deployer_grant = _deployer_persona(ids, now)
    identities.append(deployer)
    events = sorted([*events, *worst.events], key=lambda e: (e.ts, e.id))
    big = profile != "small"
    identities, roster = _roster(
        rng,
        now,
        identities,
        leavers=8 if big else 3,
        unmatched=5 if big else 2,
        named={
            dana.external_id: 21,
            "maya.patel@example.test": None,
            "liam.brooks@example.test": None,
            "noah.kim@example.test": None,
            worst.who.external_id.lower(): None,
        },
    )
    cases, case_roster = _correlation_cases(ids, now)
    identities = [*identities, *cases]
    roster = [*roster, *case_roster]
    dataset = replace(
        base,
        identities=identities,
        events=events,
        grants=[*base.grants, *worst.grants, deployer_grant],
    )
    return DemoData(
        dataset,
        [*roles, worst.role],
        [*mfa, worst.mfa],
        [*credentials, worst.key],
        roster,
        _access_links(rng, identities),
        _integrations(rng, identities, now, big=big),
        build_demo_logs(now),
    )


def load_demo(
    session: Session,
    demo: DemoData,
    *,
    big: bool = False,
    stories: Sequence[Story] = (),
    settings: Settings | None = None,
) -> None:
    """Store one demo estate in the session's organization. The caller commits."""
    load_into_database(session, demo.dataset)
    session.flush()
    RoleRepository(session).add_many(demo.roles)
    MfaRepository(session).add_many(demo.mfa)
    CredentialRepository(session).add_many(demo.credentials)
    HrRepository(session).add_many(demo.roster, synthetic=True)
    LinkRepository(session).add_many(demo.links, synthetic=True)
    IntegrationRepository(session).add_many(demo.integrations, synthetic=True)
    load_demo_collectors(session, demo.logs, demo.logs[0].now)
    for log in demo.logs:  # the attack files, sent in by hand
        if log.source_id not in ATTACK_SOURCES.values():
            continue
        EventIngestService(session).run(
            parser=log.parser, source_id=log.source_id, data=log.data, synthetic=True, now=log.now
        )
    session.flush()
    load_demo_supply(session, demo.logs[0].now, big=big)
    load_demo_exposure(session, demo.logs[0].now, big=big, settings=settings)
    load_demo_incidents(session, demo.logs[0].now, stories)


def load_demo_staff(session: Session) -> None:
    for email, role in DEMO_STAFF:
        create_user(session, email, DEMO_PASSWORD, role)
    email, role = DEMO_SSO
    linked = create_user(session, email, secrets.token_urlsafe(32), role)
    SsoAccountRepository(session).link(linked.id, "https://login.example.test demo-dana-reed")


def load_everything(
    session: Session,
    now: datetime,
    *,
    seed: int,
    profile: str,
    scenario: str | None,
    settings: Settings | None = None,
) -> list[str]:
    """The main estate, two customer organizations with a small estate each, and a login for
    every role. Returns the lines to show the person who ran it. The caller commits."""
    scope_session(session, DEFAULT_ORGANIZATION_ID)
    # SC-01 is one of the stories; building it in as well would load it twice.
    base = build_demo(
        seed, now, profile=profile, scenario=None if scenario == "SC-01" else scenario
    )
    load_demo(session, base, big=True, stories=STORIES["Default"], settings=settings)
    lines = [f"{'Default':<22} main estate ({profile})"]
    customer_logins: list[tuple[str, str]] = []
    for name, email, offset in DEMO_CUSTOMERS:
        scope_session(session, None)
        organization = OrganizationRepository(session).add(Organization(name=name))
        scope_session(session, organization.id)
        small = build_demo(seed + offset - 42, now, profile="small", scenario=None)
        load_demo(session, small, stories=STORIES[name], settings=settings)
        customer_logins.append((email, organization.id))
        lines.append(f"{name:<22} small estate")
    scope_session(session, None)
    load_demo_staff(session)
    organizations = {}
    for (name, _email, _offset), (email, organization_id) in zip(
        DEMO_CUSTOMERS, customer_logins, strict=True
    ):
        organizations[name] = organization_id
        create_user(session, email, DEMO_PASSWORD, Role.CUSTOMER, organization_id)
    for name, email in DEMO_ENTERPRISES:
        create_user(session, email, DEMO_PASSWORD, Role.ENTERPRISE, organizations[name])
    assign_demo_incidents(session)  # these three last: they need the logins above
    load_demo_access(session, now)
    load_demo_response(session, now)  # playbook runs on the incidents, with the staff assigned
    return lines
