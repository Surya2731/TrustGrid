"""Dataset generation: identities, benign background events and scripted attack scenarios."""

import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from trustgrid.datagen import scenarios
from trustgrid.datagen.scenarios import ScenarioResult, ScenarioScript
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
from trustgrid.schemas.permission import PermissionGrant

Label = Literal["attack", "benign"]

# Time starts at a fixed Monday so output never depends on the wall clock.
START = datetime(2026, 3, 2, 0, 0, tzinfo=UTC)
WINDOW = timedelta(days=7)
END = START + WINDOW  # the moment the generated permissions are judged at

SCENARIOS: dict[str, ScenarioScript] = scenarios.REGISTRY


@dataclass(frozen=True)
class ProfileSpec:
    """How big a dataset is. ``identities`` and ``events`` are the allowed (min, max) counts."""

    identity_count: int
    event_count: int
    identities: tuple[int, int]
    events: tuple[int, int]
    min_noise_ratio: int  # benign events must outnumber attack events by at least this factor


PROFILES: dict[str, ProfileSpec] = {
    "small": ProfileSpec(40, 600, (30, 60), (400, 900), min_noise_ratio=10),
    "medium": ProfileSpec(150, 4000, (100, 300), (2500, 6000), min_noise_ratio=20),
    "large": ProfileSpec(600, 20000, (400, 900), (12000, 30000), min_noise_ratio=50),
}

_FIRST = ("Ana", "Ben", "Chen", "Dara", "Eli", "Femi", "Gita", "Hugo", "Ines", "Jamal", "Kofi")
_LAST = ("Ortiz", "Nguyen", "Okafor", "Schmidt", "Rao", "Silva", "Kim", "Haddad", "Novak", "Reyes")
_CITIES = (
    ("US", "Austin", 30.27, -97.74),
    ("US", "Denver", 39.74, -104.99),
    ("DE", "Berlin", 52.52, 13.40),
    ("IN", "Pune", 18.52, 73.86),
    ("GB", "Leeds", 53.80, -1.55),
)
_MACHINE_NAMES = ("backup-job", "ci-runner", "etl-pipeline", "monitoring-agent", "report-gen")
_AI_NAMES = ("support-assistant", "code-helper", "ops-copilot")
_SHADOW_NAMES = ("legacy-import", "trial-app", "personal-token")

# (source_type, surface, action, target type, weight) for ordinary human activity.
_HUMAN_ACTIVITY: tuple[tuple[SourceType, Surface, str, str | None, int], ...] = (
    (SourceType.IDP, Surface.IDENTITY, "login", "application", 30),
    (SourceType.IDP, Surface.IDENTITY, "mfa_challenge", "application", 10),
    (SourceType.SAAS_AUDIT, Surface.SAAS, "file_view", "document", 20),
    (SourceType.SAAS_AUDIT, Surface.SAAS, "record_update", "record", 10),
    (SourceType.ENDPOINT, Surface.ENDPOINT, "process_start", "process", 15),
    (SourceType.PROXY, Surface.BROWSER, "web_request", "url", 25),
    (SourceType.CLOUD_AUDIT, Surface.CLOUD, "resource_read", "resource", 5),
    (SourceType.HELPDESK, Surface.HUMAN, "ticket_opened", "ticket", 2),
)
_MACHINE_ACTIVITY: tuple[tuple[SourceType, Surface, str, str | None, int], ...] = (
    (SourceType.CLOUD_AUDIT, Surface.CLOUD, "resource_read", "resource", 40),
    (SourceType.CLOUD_AUDIT, Surface.CLOUD, "backup_run", "resource", 20),
    (SourceType.BUILD, Surface.BUILD, "build_run", "pipeline", 25),
    (SourceType.SAAS_AUDIT, Surface.SAAS, "api_call", "record", 15),
    (SourceType.HYPERVISOR, Surface.HYPERVISOR, "vm_snapshot", "vm", 5),
)
_AI_ACTIVITY: tuple[tuple[SourceType, Surface, str, str | None, int], ...] = (
    (SourceType.AI_PLATFORM, Surface.AI, "prompt_run", "assistant", 80),
    (SourceType.AI_PLATFORM, Surface.AI, "document_search", "document", 20),
)


@dataclass(frozen=True)
class Dataset:
    """Identities and events plus the ground truth that scoring needs (PLT-04)."""

    seed: int
    profile: str
    scenario: str | None
    identities: list[Identity]
    events: list[Event]
    labels: dict[str, Label]
    expected: dict[str, Any] = field(default_factory=dict)
    grants: list[PermissionGrant] = field(default_factory=list)
    grant_truth: dict[str, tuple[str, ...]] = field(default_factory=dict)  # identity id -> rules
    script: ScenarioResult | None = None  # the whole story: lists and inventory too

    def to_fixture(self) -> dict[str, Any]:
        """The fixture file layout from the specification (section 16)."""
        return {
            "scenario": self.scenario,
            "seed": self.seed,
            "events": [e.model_dump(mode="json") for e in self.events],
            "labels": dict(self.labels),
            "expected": self.expected,
        }


class _Ids:
    """Deterministic UUIDs drawn from the seeded generator."""

    def __init__(self, rng: random.Random) -> None:
        self._rng = rng

    def next(self) -> str:
        return str(UUID(int=self._rng.getrandbits(128), version=4))


def _weighted(
    rng: random.Random,
    table: tuple[tuple[SourceType, Surface, str, str | None, int], ...],
) -> tuple[SourceType, Surface, str, str | None, int]:
    return rng.choices(table, weights=[row[4] for row in table])[0]


_NAMES_BY_CLASS: dict[IdentityClass, tuple[str, ...] | None] = {
    IdentityClass.HUMAN: None,
    IdentityClass.MACHINE: _MACHINE_NAMES,
    IdentityClass.AI_AGENT: _AI_NAMES,
    IdentityClass.SHADOW: _SHADOW_NAMES,
}


def _pick_class(rng: random.Random, index: int) -> IdentityClass:
    """About 70% human, 20% machine, 5% AI agent, 5% shadow; the first four cover every class."""
    if index < 4:
        return tuple(IdentityClass)[index]
    roll = rng.random()
    if roll < 0.70:
        return IdentityClass.HUMAN
    if roll < 0.90:
        return IdentityClass.MACHINE
    return IdentityClass.AI_AGENT if roll < 0.95 else IdentityClass.SHADOW


def _make_identities(rng: random.Random, ids: _Ids, count: int) -> list[Identity]:
    identities: list[Identity] = []
    used: set[str] = set()
    for index in range(count):
        kind = _pick_class(rng, index)
        names = _NAMES_BY_CLASS[kind]
        if names is None:
            handle = f"{rng.choice(_FIRST)}.{rng.choice(_LAST)}".lower()
            display = handle.replace(".", " ").title()
        else:
            handle = f"{rng.choice(names)}-{index:03d}"
            display = handle
        external_id = f"{handle}@example.test" if names is None else handle
        while external_id in used:
            external_id = f"{index}-{external_id}"
        used.add(external_id)
        stale = rng.random() < 0.12
        last_login = START - timedelta(days=rng.randint(100, 400) if stale else rng.randint(0, 6))
        identities.append(
            Identity(
                id=ids.next(),
                source=rng.choice(("idp", "cloud", "saas")),
                external_id=external_id,
                name=display,
                identity_class=kind,
                enabled=rng.random() > 0.05,
                last_login=last_login,
                owner=None if kind is IdentityClass.SHADOW or rng.random() < 0.1 else "it-ops",
                raw_attributes={"department": rng.choice(("sales", "eng", "finance", "it"))},
                synthetic=True,
                created_at=START - timedelta(days=rng.randint(30, 1500)),
            )
        )
    return identities


def make_identities(seed: int, count: int) -> list[Identity]:
    """Just the generated identities (no events), for tests that need a particular number."""
    rng = random.Random(seed)  # noqa: S311 # nosec B311 - reproducible test data, not security
    return _make_identities(rng, _Ids(rng), count)


@dataclass(frozen=True)
class GrantPlan:
    """Generated permissions and what each identity was built to have (the ground truth)."""

    grants: list[PermissionGrant]
    archetype: dict[str, str]  # identity id -> kind of grant set
    expected: dict[str, tuple[str, ...]]  # identity id -> the finding rules that must be found


_ARCHETYPES = (
    ("least", 40), ("typical", 30), ("none", 10), ("unknown_usage", 8),
    ("wildcard_service", 5), ("unbounded", 4), ("wildcard_all", 3),
)  # fmt: skip
_FIRST_ARCHETYPES = tuple(name for name, _ in _ARCHETYPES)  # the first few cover every kind
_SERVICES = (
    "s3", "ec2", "dynamodb", "lambda", "sqs", "sns", "logs", "rds", "glue", "athena", "sagemaker",
)  # fmt: skip
_ACTIONS = ("Get", "List", "Put", "Delete", "Describe", "Invoke", "Start", "Stop")
_CATALOG = tuple(f"{service}:{action}" for service in _SERVICES for action in _ACTIONS)
_EXPECTED = {
    "typical": ("permissions.unused",),
    "wildcard_all": ("permissions.wildcard_all",),
    "wildcard_service": ("permissions.wildcard_service",),
    "unbounded": ("permissions.unbounded_scope",),
}


def make_grants(seed: int, identities: list[Identity]) -> GrantPlan:
    """Give each identity a set of permissions of a known kind. Uses its own random stream, so
    the identities and events of a seed do not change. Judge the result at END."""
    rng = random.Random(f"{seed}-grants")  # noqa: S311 # nosec B311 - reproducible test data
    ids = _Ids(rng)
    grants: list[PermissionGrant] = []
    archetype: dict[str, str] = {}
    expected: dict[str, tuple[str, ...]] = {}

    def used(identity: Identity, permission: str, scope: str = "") -> PermissionGrant:
        return PermissionGrant(
            id=ids.next(),
            identity_id=identity.id,
            permission=permission,
            scope=scope,
            granted_at=END - timedelta(days=rng.randint(120, 900)),
            last_used=END - timedelta(days=rng.randint(0, 60), hours=rng.randint(0, 23)),
            usage_known=True,
            synthetic=True,
        )

    def idle(identity: Identity, permission: str, *, known: bool = True) -> PermissionGrant:
        stale_use = known and rng.random() < 0.5
        return PermissionGrant(
            id=ids.next(),
            identity_id=identity.id,
            permission=permission,
            granted_at=END - timedelta(days=rng.randint(120, 900)),
            last_used=END - timedelta(days=rng.randint(95, 380)) if stale_use else None,
            usage_known=known,
            synthetic=True,
        )

    for index, identity in enumerate(identities):
        if index < len(_FIRST_ARCHETYPES):
            kind = _FIRST_ARCHETYPES[index]
        else:
            kind = rng.choices([n for n, _ in _ARCHETYPES], weights=[w for _, w in _ARCHETYPES])[0]
        archetype[identity.id] = kind
        expected[identity.id] = _EXPECTED.get(kind, ())
        scope = rng.choice(("", "prod", "staging"))
        mine: list[PermissionGrant] = []
        if kind == "least":
            mine = [used(identity, p, scope) for p in rng.sample(_CATALOG, rng.randint(3, 10))]
        elif kind == "typical":
            names = rng.sample(_CATALOG, rng.randint(8, 25))
            unused = max(1, round(len(names) * rng.uniform(0.2, 0.8)))
            mine = [idle(identity, p) for p in names[:unused]]
            mine += [used(identity, p, scope) for p in names[unused:-1]]
            mine.append(
                PermissionGrant(  # granted recently and not used yet: new, not unused
                    id=ids.next(),
                    identity_id=identity.id,
                    permission=names[-1],
                    granted_at=END - timedelta(days=rng.randint(1, 60)),
                    usage_known=True,
                    synthetic=True,
                )
            )
        elif kind in ("wildcard_all", "wildcard_service", "unbounded"):
            names = rng.sample(_CATALOG, rng.randint(3, 6))
            mine = [used(identity, p, scope) for p in names]
            if kind == "wildcard_all":
                mine.append(used(identity, "*:*"))
            elif kind == "wildcard_service":
                mine.append(used(identity, rng.choice(("iam:*", "s3:*", "kms:*"))))
            else:
                mine[0] = used(identity, names[0], "*")
        elif kind == "unknown_usage":
            mine = [idle(identity, p, known=False) for p in rng.sample(_CATALOG, rng.randint(2, 8))]
        grants.extend(mine)
    return GrantPlan(grants, archetype, expected)


def _internal_ip(rng: random.Random) -> str:
    return f"10.{rng.randint(0, 20)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _background_events(
    rng: random.Random, ids: _Ids, identities: list[Identity], count: int
) -> list[Event]:
    pool = [i for i in identities if i.enabled]
    events: list[Event] = []
    for _ in range(count):
        who = rng.choice(pool)
        if who.identity_class is IdentityClass.HUMAN:
            row, actor_type = _weighted(rng, _HUMAN_ACTIVITY), ActorType.HUMAN
        elif who.identity_class is IdentityClass.AI_AGENT:
            row, actor_type = _weighted(rng, _AI_ACTIVITY), ActorType.AI_AGENT
        else:
            row, actor_type = _weighted(rng, _MACHINE_ACTIVITY), ActorType.MACHINE
        source_type, surface, action, target_type, _weight = row
        # Working hours cluster on weekdays; machines run around the clock.
        if actor_type is ActorType.HUMAN:
            day = rng.choices(range(7), weights=[5, 5, 5, 5, 5, 1, 1])[0]
            seconds = int(rng.triangular(8 * 3600, 19 * 3600, 13 * 3600))
        else:
            day, seconds = rng.randrange(7), rng.randrange(86400)
        country, city, lat, lon = _CITIES[_stable_hash(who.external_id) % len(_CITIES)]
        events.append(
            Event(
                id=ids.next(),
                ts=START + timedelta(days=day, seconds=seconds, microseconds=rng.randrange(10**6)),
                source_type=source_type,
                source_id=f"{source_type.value}-01",
                surface=surface,
                actor=Actor(id=who.external_id, type=actor_type, name=who.name),
                action=action,
                target=None
                if target_type is None
                else Target(type=target_type, id=f"{target_type}-{rng.randint(1, 400):03d}"),
                outcome=Outcome.FAILURE if rng.random() < 0.03 else Outcome.SUCCESS,
                src_ip=_internal_ip(rng),
                device_id=f"dev-{_stable_hash(who.external_id) % 90:03d}",
                geo=Geo(country=country, city=city, lat=lat, lon=lon),
                synthetic=True,
            )
        )
    return events


def _stable_hash(text: str) -> int:
    """A small, stable hash (Python's built-in ``hash`` changes between runs)."""
    value = 0
    for char in text:
        value = (value * 31 + ord(char)) % 1_000_003
    return value


def run_script(scenario: str, identities: list[Identity] | None = None) -> ScenarioResult:
    """One scenario's own events and inventory, the same every time."""
    script_rng = random.Random(f"{scenario}-script")  # noqa: S311 # nosec B311 - reproducible
    return SCENARIOS[scenario](START, _Ids(script_rng).next, identities or [])


def generate(seed: int = 42, profile: str = "medium", scenario: str | None = None) -> Dataset:
    """Build one dataset. Raises ValueError for an unknown profile or scenario."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; choose one of: {', '.join(PROFILES)}")
    if scenario is not None and scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; choose one of: {', '.join(SCENARIOS)}")

    spec = PROFILES[profile]
    rng = random.Random(seed)  # noqa: S311 # nosec B311 - reproducible test data, not security
    ids = _Ids(rng)

    identities = _make_identities(rng, ids, spec.identity_count)
    grant_plan = make_grants(seed, identities)
    events = _background_events(rng, ids, identities, spec.event_count)
    labels: dict[str, Label] = {e.id: "benign" for e in events}
    expected: dict[str, Any] = {"rules": [], "incident": None}

    result: ScenarioResult | None = None
    if scenario is not None:
        result = run_script(scenario, identities)
        identities = [*identities, *result.identities]
        events = [*events, *result.attack_events, *result.benign_events]
        labels.update({e.id: "attack" for e in result.attack_events})
        labels.update({e.id: "benign" for e in result.benign_events})
        expected = result.expected

    events.sort(key=lambda e: (e.ts, e.id))
    return Dataset(
        seed=seed,
        profile=profile,
        scenario=scenario,
        identities=identities,
        events=events,
        labels=labels,
        expected=expected,
        grants=grant_plan.grants,
        grant_truth=grant_plan.expected,
        script=result,
    )
