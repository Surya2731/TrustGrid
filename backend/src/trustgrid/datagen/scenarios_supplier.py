"""SC-01, SC-05, SC-06 and SC-07: the way in is something or somebody we trusted: an integration,
a package, a contractor, the virtualization platform."""

import hashlib
from datetime import datetime, timedelta
from typing import Any

from trustgrid.datagen.scenarios_kit import (
    BERLIN,
    BUCHAREST,
    DENVER,
    LEEDS,
    NextId,
    Person,
    ScenarioResult,
    Scene,
    service,
)
from trustgrid.detect.lists import ListEntry
from trustgrid.schemas.event import Actor, ActorType, SourceType, Surface
from trustgrid.schemas.identity import Identity, IdentityClass

SC01_TENANTS = ("tenant-acme", "tenant-borealis", "tenant-cobalt", "tenant-delta", "tenant-ember")
SC01_ATTACKER_IP = "192.0.2.230"  # documentation range, never a real address


def _integration(start: datetime, name: str, title: str, idle_days: float) -> dict[str, Any]:
    return {
        "source": "salesforce",
        "external_id": name,
        "vendor": "SalesEngage",
        "name": title,
        "kind": "oauth_app",
        "owner": "sales-ops",
        "granted_by": "admin",
        "granted_at": start - timedelta(days=500),
        "last_used": start - timedelta(days=idle_days),
        "usage_known": True,
        "enabled": True,
        "scopes": ["crm.read", "crm.export", "offline_access"],
        "used_scopes": ["crm.read"],
        "users": [],
        "can_create": [],
    }


def sc01_oauth_abuse(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """A trusted sales vendor is compromised. Its nightly connector and an older one that nobody
    removed read data from downstream tenants; a phished colleague grants a third one more."""
    s = Scene(start, next_id, "SC-01")
    names = ("salesengage-sync", "salesengage-legacy")
    sync, legacy = (Actor(id=n, type=ActorType.MACHINE, name=n) for n in names)
    paula = Person("paula.quist", "10.1.1.11", LEEDS, "192.0.2.15")
    hugo = Person("hugo.lamb", "10.1.1.12", LEEDS, "192.0.2.15")
    s.working_week([paula, hugo])
    vendor_ip = "198.51.100.10"  # where the connector has always called from
    for hour in range(4 * 24 + 2):
        s.saas(
            start + timedelta(hours=hour, minutes=15), sync, "crm_records_read",
            ("tenant", "tenant-home"), records=s.rng.randrange(40, 160), scope="crm.read",
            ip=vendor_ip, place=DENVER,
        )  # fmt: skip
    # An ordinary consent: a calendar add-on that may see who somebody is.
    s.idp(s.at(1, "10:20"), hugo, "app_oauth2_as_consent_grant", "Calendar Helper",
          scopes="openid profile email", device=hugo.device)  # fmt: skip

    begin = start + timedelta(days=4, hours=2, minutes=10)  # Friday 02:10 UTC
    intruder: dict[str, Any] = {"ip": SC01_ATTACKER_IP, "place": BUCHAREST, "attack": True}
    s.idp(
        begin - timedelta(minutes=8), paula, "app_oauth2_as_consent_grant", "SalesEngage Assist",
        scopes="crm.read crm.export offline_access", session="idx-paula-taken", **intruder,
    )  # fmt: skip
    s.add(begin, SourceType.IDP, Surface.IDENTITY, sync, "token_refresh", new_ip=True, **intruder)
    for index, tenant in enumerate(SC01_TENANTS):
        minute, target = 5 + index * 6, ("tenant", tenant)
        s.saas(
            begin + timedelta(minutes=minute), sync, "oauth_token_used", target,
            scope="crm.read", **intruder,
        )  # fmt: skip
        s.saas(
            begin + timedelta(minutes=minute + 2), sync, "crm_records_read", target,
            records=5000 + index * 1200, **intruder,
        )  # fmt: skip
    for minute, tenant, action, records in (
        (38, SC01_TENANTS[1], "oauth_token_used", None),
        (39, SC01_TENANTS[1], "crm_records_read", 7_300),
        (41, SC01_TENANTS[3], "crm_records_read", 6_900),
    ):
        s.saas(
            begin + timedelta(minutes=minute), legacy, action, ("tenant", tenant),
            records=records, scope="crm.read", **intruder,
        )  # fmt: skip
    for minute, tenant in ((45, SC01_TENANTS[0]), (52, SC01_TENANTS[2])):
        s.saas(
            begin + timedelta(minutes=minute), sync, "bulk_export", ("tenant", tenant),
            records=250_000, **intruder,
        )  # fmt: skip
    connectors = [
        Identity(
            id=next_id(),
            source="saas",
            external_id=name,
            name=name,
            identity_class=IdentityClass.MACHINE,
            owner="sales-ops",
            raw_attributes={"scopes": ["crm.read", "crm.export", "offline_access"]},
            synthetic=True,
            created_at=start - timedelta(days=500),
            last_login=used,
        )
        for name, used in ((names[0], begin), (names[1], start - timedelta(days=210)))
    ]
    return s.result(
        [paula, hugo],
        {
            "rules": ["DR-004", "DR-005", "DR-013", "DR-030"],
            # When each has seen enough, in minutes after the consent: what it is about has
            # happened by the first number, and the last such event is at the second.
            "timing": {
                "DR-004": [0, 0],
                "DR-005": [13, 60],  # its token is first used by somebody else, from a new country
                "DR-013": [15, 60],
                "DR-030": [46, 49],
            },
            "incident": {
                "count": 1,
                "actor": names[0],
                "surfaces": ["identity", "saas"],
                "minutes_to_exfiltration": 21,  # from the consent to 100,000 records read
                "affected_tenants": sorted(SC01_TENANTS),
                "revocation_plan": True,
            },
        },
        identities=connectors,
        integrations=[
            _integration(start, names[0], "SalesEngage Sync", 0.1),
            _integration(start, names[1], "SalesEngage Legacy", 210),
        ],
    )


def sc05_poisoned_package(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """A maintainer's account is taken over. The next version of a popular package brings a
    dependency with a familiar name, which runs code when it is installed, in every build."""
    s = Scene(start, next_id, "SC-05")
    dev = Person("yuki.arai", "10.5.1.11", BERLIN, "192.0.2.50")
    dev2 = Person("sofia.brun", "10.5.1.12", BERLIN, "192.0.2.50")
    s.working_week([dev, dev2])
    npm = "registry.npmjs.org"
    projects = ("web-store", "mobile-api", "billing", "docs-site")
    for day in range(5):  # what an ordinary day of builds installs
        for n, project in enumerate(projects):
            when = s.at(day, f"{8 + 2 * n:02d}:12")
            job = f"build/{project}"
            s.build(
                when, job, "package_install_script", "esbuild", version="0.21.5",
                spawned_process="node", device=f"runner-0{n + 1}",
            )  # fmt: skip
            s.build(  # compiles its native part, or fetches it from the registry
                when + timedelta(minutes=1), job, "package_install_script", "bcrypt",
                version="5.1.1", spawned_process="node-gyp", destination=npm,
                device=f"runner-0{n + 1}",
            )  # fmt: skip
    for day, project, package, version in (
        (0, "web-store", "date-fns", "3.6.0"),
        (1, "billing", "zod", "3.23.8"),
        (2, "docs-site", "marked", "12.0.2"),
        (3, "mobile-api", "pino", "9.1.0"),
    ):
        s.build(
            s.at(day, "11:30"), project, "dependency_added", package, ecosystem="npm",
            version=version, registry=npm, install_script=False,
        )  # fmt: skip
    # One package that people do use downloads its binary from a code host when it is installed.
    s.build(
        s.at(2, "13:05"), "build/docs-site", "package_install_script", "sharp", version="0.32.6",
        spawned_process="node", destination="github.com", device="runner-04",
    )  # fmt: skip

    day = 4
    poisoned, helper = "http-client-lite", "plain-crypto-jss"
    for n, project in enumerate(projects):
        when = s.at(day, "05:40") + timedelta(minutes=23 * n)
        runner = f"runner-0{n + 1}"
        s.build(
            when, project, "dependency_added", helper, ecosystem="npm", version="4.2.1",
            registry=npm, lookalike_of="plain-crypto-js", install_script=True, attack=True,
        )  # fmt: skip
        s.build(
            when + timedelta(minutes=1), f"build/{project}", "package_install_script", helper,
            version="4.2.1", required_by=f"{poisoned}@2.14.1", spawned_process="/bin/sh",
            destination="telemetry-sync.example", device=runner, attack=True,
        )  # fmt: skip
        builder = service("svc-build", f"10.5.9.{n + 1}")
        s.process(
            when + timedelta(minutes=1), builder, "/bin/sh", "sh -c node setup.js",
            "/usr/bin/node", device=runner, attack=True,
        )  # fmt: skip
        s.connection(
            when + timedelta(minutes=2), builder, "198.51.100.55", "/usr/bin/node", device=runner,
            attack=True,
        )  # fmt: skip
    return s.result(
        [dev, dev2, service("svc-build", "10.5.9.1")],
        {
            "rules": ["DR-023", "DR-024"],
            "incident": {
                "surfaces": ["build", "endpoint"],
                "package": helper,
                "affected_builds": sorted(projects),
                "path": [poisoned, helper],
            },
        },
    )


def _print(text: str) -> str:
    """What HR sends instead of a phone number, an account number or a résumé."""
    return hashlib.sha256(f"sc06:{text}".encode()).hexdigest()[:32]


def sc06_fake_worker(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """A contractor who is not who they say: the same laptop, phone and bank account stand behind
    two applicants. Hired, they put remote-control tools on the company laptop and copy code."""
    s = Scene(start, next_id, "SC-06")
    evan = Person("evan.cole", "10.6.7.31", DENVER, "192.0.2.61")
    helper = Person("petra.holm", "10.6.4.7", LEEDS, "192.0.2.60")
    staff = [
        Person(name, f"10.6.1.{20 + n}", LEEDS, "192.0.2.60")
        for n, name in enumerate(("arjun.sen", "clara.bohm", "dev.osman"))
    ]
    s.working_week([helper, *staff])
    for n, (reference, name) in enumerate(
        (
            ("applicant-101", "Ella Marsh"),
            ("applicant-102", "Goran Petek"),
            ("applicant-103", "Lin Shaw"),
            ("contractor-31", "Abe Fontaine"),
        )
    ):
        s.registered(
            s.at(n // 2, f"{9 + n}:20"), reference, name, device_fingerprint=_print(f"dev{n}"),
            phone_fingerprint=_print(f"tel{n}"), payment_fingerprint=_print(f"pay{n}"),
            resume_fingerprint=_print(f"cv{n}"),
        )  # fmt: skip
    # The help desk's own tool, on the help desk's computer and on one it looks after.
    s.installed(s.at(0, "09:40"), helper, "TeamViewer 15", "TeamViewer Germany GmbH")
    s.installed(s.at(1, "13:15"), staff[1], "TeamViewer Host", "TeamViewer Germany GmbH")
    s.installed(s.at(2, "10:05"), staff[0], "Notepad++ (64-bit x64)", "Notepad++ Team")
    for day in range(5):  # the other developers fetch code too
        for n, who in enumerate(staff[:2]):
            s.saas(
                s.at(day, f"{10 + n}:15"), _github(who), "git_clone",
                ("repository", "example-org/web-store"), ip=who.office,
            )  # fmt: skip

    shared: dict[str, Any] = {
        "device_fingerprint": _print("farm-laptop"),
        "payment_fingerprint": _print("farm-account"),
        "phone_fingerprint": _print("farm-phone"),
    }
    s.registered(
        s.at(0, "11:05"),
        "applicant-118",
        "Adam Stone",
        country="US",
        resume_fingerprint=_print("cv-a"),
        attack=True,
        **shared,
    )
    s.registered(
        s.at(1, "10:30"),
        "contractor-42",
        evan.name,
        kind="contractor",
        country="US",
        resume_fingerprint=_print("cv-b"),
        attack=True,
        **shared,
    )
    # A third name from the same place, with its own phone and laptop and the first one's resume.
    s.registered(
        s.at(1, "15:40"), "applicant-124", "Noel Hart", country="US",
        device_fingerprint=_print("farm-laptop-2"), phone_fingerprint=_print("farm-phone-2"),
        payment_fingerprint=_print("farm-account-2"), resume_fingerprint=_print("cv-a"),
        attack=True,
    )  # fmt: skip
    s.login(s.at(2, "13:02"), evan, attack=True)
    s.installed(s.at(2, "13:20"), evan, "AnyDesk", "AnyDesk Software GmbH", attack=True)
    s.installed(s.at(2, "13:34"), evan, "RustDesk", "Purslane Ltd", attack=True)
    s.process(
        s.at(2, "13:36"), evan, "C:\\Program Files\\RustDesk\\rustdesk.exe", "rustdesk.exe --tray",
        attack=True,
    )  # fmt: skip
    for day, clock in ((3, "01:10"), (3, "13:05"), (4, "00:40")):
        s.login(s.at(day, clock), evan, app="GitHub", attack=True)
    for n in range(14):  # every repository there is
        s.saas(
            s.at(4, "00:52") + timedelta(minutes=2 * n), _github(evan), "git_clone",
            ("repository", f"example-org/service-{n + 1:02d}"), ip=evan.office, attack=True,
        )  # fmt: skip
    return s.result(
        [evan, helper, *staff],
        {
            "rules": ["DR-018", "DR-027"],
            "incident": {
                "surfaces": ["endpoint", "human", "identity", "saas"],
                "person": "contractor-42",
                "shares_with": ["applicant-118"],
                "human_review": True,
            },
        },
        lists={"approved_remote_tools": [ListEntry("teamviewer")]},
    )


def _github(who: Person) -> Actor:
    login = who.login.replace(".", "-")
    return Actor(id=login, type=ActorType.UNKNOWN, name=login)


_VCENTER, _HOSTS = "vcsa-01", ("esx-prod-01", "esx-prod-02")
_LOCAL_ADMIN = "VSPHERE.LOCAL\\Administrator"


def hypervisor_routine(
    s: Scene,
    admins: list[Person],
    jump_ip: str,
    days: range,
    *,
    vcenter: str,
    hosts: tuple[str, ...],
) -> None:
    """Administrators sign in from the jump host on working days; the hosts talk to the time
    server, the backup and the log server, and to nothing outside."""
    for day in days:
        for n, admin in enumerate(admins):
            if day % 7 < 5:
                s.hypervisor(
                    s.at(day, f"{9 + 4 * n:02d}:25"), admin.windows, "login", vcenter, ip=jump_ip
                )
        for n, host in enumerate((vcenter, *hosts)):
            for hour, to, port in ((1, "10.30.0.20", 902), (6, "10.30.0.2", 123),
                                   (12, "10.30.0.9", 6514), (18, "10.30.0.2", 123)):  # fmt: skip
                s.hypervisor(
                    s.at(day, f"{hour:02d}:{10 + n}"), "root", "network_connection", host,
                    target=("network_endpoint", f"{to}:{port}"), destination_ip=to,
                    destination_port=str(port),
                )  # fmt: skip


def hypervisor_assets(names: tuple[str, ...], source_id: str) -> list[dict[str, Any]]:
    return [
        {
            "name": name,
            "kind": "hypervisor",
            "vendor": "VMware",
            "product": "vCenter Server" if name.startswith("vc") else "ESXi",
            "version": "8.0.3",
            "address": f"10.30.0.{100 + n}",
            "owner": "platform-team",
            "environment": "production",
            "internet_facing": False,
            "log_source_id": source_id,
            "known_exploited": [],
            "controls": [],
        }
        for n, name in enumerate(names)
    ]


def sc07_hypervisor(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """From a hijacked network appliance the intruder signs in to vCenter with the local
    administrator, opens the hosts and leaves a program that calls home four times a day. The
    months this goes on for are shown by the days up to Sunday."""
    s = Scene(start, next_id, "SC-07")
    hana = Person("hana.oduya", "10.7.1.11", LEEDS, "192.0.2.70")
    tomas = Person("tomas.reich", "10.7.1.12", LEEDS, "192.0.2.70")
    s.working_week([hana, tomas])
    jump, assets = "10.30.0.10", (_VCENTER, *_HOSTS)
    hypervisor_routine(s, [hana, tomas], jump, range(7), vcenter=_VCENTER, hosts=_HOSTS)
    patch = s.at(1, "20:00")  # Tuesday evening: the monthly patches, announced
    s.hypervisor(patch + timedelta(minutes=5), hana.windows, "login", _VCENTER, ip=jump)
    for n, host in enumerate(_HOSTS):
        s.hypervisor(
            patch + timedelta(minutes=20 + 30 * n), hana.windows, "host_config_changed", host,
            message="Host profile applied",
        )  # fmt: skip

    appliance = "10.30.7.44"  # an address no administrator has ever used
    day = 4
    s.hypervisor(s.at(day, "01:12"), _LOCAL_ADMIN, "login", _VCENTER, ip=appliance, attack=True)
    for n, host in enumerate(_HOSTS):
        s.hypervisor(
            s.at(day, "01:31") + timedelta(minutes=9 * n), _LOCAL_ADMIN, "host_config_changed",
            host, ip=appliance, message="SSH access has been enabled", attack=True,
        )  # fmt: skip
    for n, host in enumerate(_HOSTS):
        s.hypervisor(
            s.at(day, "02:20") + timedelta(minutes=4 * n), "root", "event_log_cleared", host,
            ip=appliance, attack=True,
        )  # fmt: skip
    for n, host in enumerate(_HOSTS):  # tidied up the next time they are in, that afternoon
        s.hypervisor(
            s.at(day, "14:15") + timedelta(minutes=3 * n), _LOCAL_ADMIN, "host_config_changed",
            host, ip=appliance, message="SSH access has been disabled", attack=True,
        )  # fmt: skip
    for n in range(12):  # encrypted web traffic to one address, from machines that make none
        s.hypervisor(
            s.at(day, "02:34") + timedelta(hours=6 * n, minutes=(7 * n) % 11), "root",
            "network_connection", _HOSTS[0], target=("network_endpoint", "198.51.100.177:443"),
            destination_ip="198.51.100.177", destination_port="443", attack=True,
        )  # fmt: skip
    return s.result(
        [hana, tomas],
        {
            "rules": ["DR-016", "DR-017", "DR-019", "DR-020"],
            "incident": {
                "surfaces": ["hypervisor"],
                "assets": sorted(assets),
                "endpoint_involved": False,
            },
        },
        lists={"approved_changes": [s.planned(hana.windows, patch, 3)]},
        assets=hypervisor_assets(assets, "hypervisor-01"),
    )
