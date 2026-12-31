"""Demo data for remote tools, infrastructure and people risk (TRM-11, TRM-12, IDN-13).

Every state has something to show: a tool that is approved, one nobody approved and one that is
approved on another device only; a hypervisor that is looked after, one that went silent, one
nobody owns and a VPN gateway with a flaw that is used in attacks; people who share a device, a
payment account or a phone number, somebody who seems to be elsewhere, somebody whose VPN explains
it, and one case that a person has already cleared.

Everybody and everything here is invented. What is typed below for device, phone, payment account
and resume goes through the same reader as an uploaded file, so only fingerprints are stored.
"""

from datetime import datetime, timedelta
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from pydantic import SecretStr
from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.exposure_repository import PeopleRepository
from trustgrid.db.reference_repository import ReferenceRepository
from trustgrid.db.repositories import EventRepository
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.exposure.import_service import person_key, save_assets, save_people
from trustgrid.exposure.remote_tools import LIST
from trustgrid.exposure.rows import ParsedRow, parse_asset, parse_person
from trustgrid.exposure.service import review_person
from trustgrid.exposure.words import same_key
from trustgrid.ingest.files import FileLimits
from trustgrid.schemas.event import Actor, ActorType, Event, Outcome, SourceType, Surface, Target

_LIMITS = FileLimits(max_rows=100, max_columns=50, max_cell_chars=2000)
_BY = "admin@demo.test"
_VIKTOR, _MAYA, _LIAM, _NOAH = (
    f"{name}@example.test" for name in ("viktor.hale", "maya.patel", "liam.brooks", "noah.kim")
)


# Remote tools -----------------------------------------------------------------------------------
def _tool_events(now: datetime, *, big: bool) -> list[tuple[timedelta, str, str, str, str]]:
    """How long ago, on which device, who, what happened, and the product or program."""
    day = timedelta(days=1)
    ran, installed = "process_create", "software_installed"
    teamviewer = r"C:\Program Files\TeamViewer\TeamViewer_Service.exe"
    events = [
        (20 * day, "IT-HELP-01", _LIAM, installed, "TeamViewer"),
        (3 * day, "IT-HELP-01", _LIAM, ran, teamviewer),
        (1 * day, "IT-HELP-01", _LIAM, ran, teamviewer),
        (2 * day, "WS-MAYA", _MAYA, ran, r"C:\Users\maya.patel\Downloads\AnyDesk.exe"),
    ]
    if big:
        events += [
            (12 * day, "FIN-SRV-02", _NOAH, installed, "ScreenConnect Client"),
            (4 * day, "FIN-SRV-02", _NOAH, ran,
             r"C:\Program Files (x86)\ScreenConnect Client\ScreenConnect.ClientService.exe"),
            (25 * day, "BUILD-01", _VIKTOR, installed, "Splashtop Streamer"),
            (5 * day, "WS-VIKTOR", _VIKTOR, installed, "Splashtop Streamer"),
        ]  # fmt: skip
    return events


def _load_remote_tools(session: Session, now: datetime, *, big: bool) -> None:
    organization = organization_for_insert(session)
    events = []
    for n, (ago, device, who, action, what) in enumerate(_tool_events(now, big=big)):
        was_installed = action == "software_installed"
        events.append(
            Event(
                id=str(uuid5(NAMESPACE_URL, f"trustgrid-demo-edr|{organization}|{now}|{n}")),
                ts=now - ago,
                source_type=SourceType.ENDPOINT,
                source_id="demo-edr",
                surface=Surface.ENDPOINT,
                actor=Actor(id=who, type=ActorType.HUMAN, name=who),
                action=action,
                target=Target(type="software", id=what) if was_installed else None,
                outcome=Outcome.SUCCESS,
                device_id=device,
                attributes={} if was_installed else {"image": what},
                synthetic=True,
            )
        )
    EventRepository(session).insert_new(events)
    lists = ReferenceRepository(session)
    approved = [
        (LIST, "teamviewer", None, "The help desk uses it"),
        (LIST, "splashtop", "build-01", "Only for the build machine"),
        ("approved_registries", "packages.corp.example", None, "Our own packages"),
    ]
    for name, value, scope, note in approved:
        if not lists.has(name, value, scope, None, None):
            lists.add(
                name, value, scope=scope, note=note, created_by=_BY, synthetic=True,
                created_at=now - timedelta(days=60),
            )  # fmt: skip


# Infrastructure ---------------------------------------------------------------------------------
_ASSET = ("name", "kind", "vendor", "product", "version", "address", "owner", "environment",
          "internet_facing", "log_source_id", "known_exploited", "controls")  # fmt: skip
_SMALL_ASSETS: tuple[tuple[Any, ...], ...] = (
    ("vcsa-01", "management", "VMware", "vCenter Server", "8.0.3", "10.9.9.2",
     "infra@example.test", "production", False, "demo-vcenter", "", "mfa segmentation"),
    ("esx-prod-01", "hypervisor", "VMware", "ESXi", "8.0.3", "10.9.9.11",
     "infra@example.test", "production", False, "demo-vcenter", "", "segmentation"),
    ("esx-test-01", "hypervisor", "VMware", "ESXi", "7.0.1", "10.9.8.11",
     "", "test", False, "", "", ""),
    ("vpn-gw-01", "vpn", "Example Networks", "Remote Access Gateway", "9.1", "198.51.100.10",
     "network@example.test", "production", True, "demo-vpn", "CVE-2024-21887", "mfa"),
)  # fmt: skip
_MORE_ASSETS: tuple[tuple[Any, ...], ...] = (
    ("esx-prod-02", "hypervisor", "VMware", "ESXi", "8.0.3", "10.9.9.12",
     "infra@example.test", "production", False, "demo-vcenter", "", "segmentation"),
    ("fw-edge-01", "firewall", "Example Networks", "Edge Firewall", "11.2", "198.51.100.1",
     "network@example.test", "production", True, "demo-proxy", "", "ips"),
    ("lb-edge-01", "edge", "Example Networks", "Application Gateway", "13.1", "198.51.100.20",
     "", "production", True, "", "CVE-2023-4966, CVE-2023-3519", "waf virtual_patch"),
    ("idrac-fin-02", "management", "Dell", "iDRAC", "5.10", "198.51.100.44",
     "infra@example.test", "production", True, "", "", ""),
    ("backup-01", "other", "Example Storage", "Backup Appliance", "4.2", "10.9.7.5",
     "infra@example.test", "production", False, "demo-backup", "", "segmentation"),
)  # fmt: skip


def _fields(parsed: ParsedRow) -> dict[str, Any]:
    if parsed.fields is None:
        raise ValueError(f"a demo row is wrong: {parsed.errors}")
    return parsed.fields


def _load_infrastructure(session: Session, now: datetime, *, big: bool) -> None:
    rows = [*_SMALL_ASSETS, *(_MORE_ASSETS if big else ())]
    save_assets(
        session,
        [
            _fields(parse_asset(n, dict(zip(_ASSET, row, strict=True)), _LIMITS))
            for n, row in enumerate(rows, 1)
        ],
        now - timedelta(days=6),
        synthetic=True,
    )
    # A gateway that did send, and then stopped nine days ago.
    organization = organization_for_insert(session)
    EventRepository(session).insert_new(
        [
            Event(
                id=str(uuid5(NAMESPACE_URL, f"trustgrid-demo-vpn|{organization}|{now}|{n}")),
                ts=now - timedelta(days=9, hours=n),
                source_type=SourceType.PROXY,
                source_id="demo-vpn",
                surface=Surface.NETWORK,
                actor=Actor(id=who, type=ActorType.HUMAN, name=who),
                action="login",
                outcome=Outcome.SUCCESS,
                device_id="vpn-gw-01",
                synthetic=True,
            )
            for n, who in enumerate((_MAYA, _NOAH, _LIAM))
        ]
    )


# People -----------------------------------------------------------------------------------------
_RESUME = (
    "Backend engineer with eight years on payment systems, first in a small agency and then in "
    "two product teams, mostly with Python and databases, and some work on call"
)
_US = {"claimed_country": "US", "seen_country": "US", "timezone": "America/New_York",
       "uses_vpn": False}  # fmt: skip
_SMALL_PEOPLE: tuple[dict[str, Any], ...] = (
    {"reference": "CAND-1041", "name": "Avery Sample", **_US, "device_id": "demo-laptop-7f3a",
     "phone": "+1 202 555 0111", "resume_text": _RESUME},
    {"reference": "CAND-1058", "name": "Jordan Example", **_US, "device_id": "DEMO-LAPTOP-7F3A",
     "phone": "+1 202 555 0112"},
    {"reference": "CAND-1063", "name": "Riley Placeholder", "claimed_country": "US",
     "seen_country": "BR", "timezone": "America/Sao_Paulo", "uses_vpn": False,
     "phone": "+1 202 555 0113"},
    {"reference": "CAND-1070", "name": "Casey Specimen", **_US, "device_id": "demo-laptop-22c1",
     "phone": "+1 202 555 0114"},
    {"reference": "CONT-0207", "name": "Morgan Testcase", "kind": "contractor",
     "claimed_country": "DE", "seen_country": "NL", "timezone": "Europe/Berlin", "uses_vpn": True,
     "payment_account": "DEMO-ACCOUNT-5501"},
)  # fmt: skip
_MORE_PEOPLE: tuple[dict[str, Any], ...] = (
    {"reference": "CONT-0211", "name": "Quinn Mockup", "kind": "contractor", **_US,
     "payment_account": "DEMO-ACCOUNT-8842", "phone": "+1 202 555 0120"},
    {"reference": "CONT-0219", "name": "Rowan Fixture", "kind": "contractor", **_US,
     "payment_account": "demo account 8842", "phone": "+1 202 555 0121"},
    {"reference": "CAND-1077", "name": "Skyler Dummy", "claimed_country": "CA",
     "seen_country": "CA", "timezone": "America/Toronto", "uses_vpn": False,
     "phone": "+1 202 555 0130"},
    {"reference": "CAND-1082", "name": "Emerson Stub", "claimed_country": "CA",
     "seen_country": "CA", "timezone": "America/Vancouver", "phone": "(202) 555-0130"},
    {"reference": "CAND-1090", "name": "Finley Draft", **_US, "resume_text": _RESUME.upper()},
    {"reference": "CAND-1093", "name": "Harper Proxy", "claimed_country": "GB",
     "seen_country": "GB", "timezone": "Asia/Tokyo", "uses_vpn": False},
    {"reference": "EMP-0032", "name": "Dakota Sampleton", "kind": "employee", **_US,
     "device_id": "demo-laptop-91bd"},
)  # fmt: skip


def _load_people(session: Session, settings: Settings, now: datetime, *, big: bool) -> None:
    key = person_key(settings, session)
    rows = [*_SMALL_PEOPLE, *(_MORE_PEOPLE if big else ())]
    save_people(
        session,
        [_fields(parse_person(n, row, _LIMITS, key)) for n, row in enumerate(rows, 1)],
        now - timedelta(days=2),
        synthetic=True,
    )
    session.flush()
    decided = [("CAND-1063", "checking", "Asked for a second video call")]
    if big:
        decided.append(("CAND-1082", "cleared", "Two people in one family, both seen on video"))
    known = PeopleRepository(session).existing()
    for reference, review, note in decided:
        if not known[same_key(reference)].synthetic:
            continue  # somebody real has this reference: nothing invented is decided about them
        review_person(
            session, known[same_key(reference)].id, review=review, note=note, by=_BY,
            now=now - timedelta(days=1),
        )  # fmt: skip


def load_demo_exposure(
    session: Session, now: datetime, *, big: bool, settings: Settings | None = None
) -> None:
    """For the session's organization. `big`: the main estate. The caller commits."""
    _load_remote_tools(session, now, big=big)
    _load_infrastructure(session, now, big=big)
    # Without the app's settings the fingerprints get a key of their own. The demo's people still
    # match each other; only somebody imported later would not match them.
    settings = settings or Settings.model_construct(jwt_secret=SecretStr("demo"))
    _load_people(session, settings, now, big=big)
