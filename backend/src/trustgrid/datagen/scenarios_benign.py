"""SC-12: a normal week. Nothing in it is an attack and no rule should say so.

It is deliberately not a quiet week. Everything here happens in ordinary companies and looks, one
event at a time, like something in SC-01 to SC-11.
"""

from datetime import datetime, timedelta
from typing import Any

from trustgrid.datagen.scenarios_kit import (
    DENVER,
    GB,
    LEEDS,
    MB,
    OSAKA,
    NextId,
    Person,
    ScenarioResult,
    Scene,
    service,
)
from trustgrid.datagen.scenarios_supplier import hypervisor_assets, hypervisor_routine
from trustgrid.detect.lists import ListEntry
from trustgrid.schemas.credential import Credential
from trustgrid.schemas.event import Actor, ActorType
from trustgrid.schemas.identity import Identity

_OFFICE_IP = "192.0.2.120"
_PROMPTS = (
    ("Summarise this week's sales figures by region in one paragraph", 900),
    ("Draft a mail that thanks the supplier for the quick delivery", 500),
    ("How do I reset my password for the time tracking tool?", 250),
    ("What is our password policy, and how long must it be?", 300),
    ("Write a unit test for the function that rounds prices", 1_400),
    ("Explain how access tokens work, for somebody new to the team", 1_100),
    ("Translate this paragraph into German", 650),
    ("How should I rotate the API key of my own test project?", 420),
)


def sc12_benign_baseline(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """A normal week with things that look odd but are fine: no alert is wanted."""
    s = Scene(start, next_id, "SC-12")

    def person(login: str, n: int) -> Person:
        return Person(login, f"10.12.1.{n}", LEEDS, _OFFICE_IP)

    admin, admin2 = person("frida.holt", 11), person("ben.carver", 12)
    desk, traveller = person("mona.reiter", 13), person("kai.sommer", 14)
    designer, seller = person("lucy.tran", 15), person("omar.farid", 16)
    dev, dev2 = person("nora.weil", 17), person("piet.maas", 18)
    staff = [desk, designer, seller, dev, dev2]
    people = [admin, admin2, *staff, traveller]
    backup, etl = service("svc-nightly-backup", "10.12.9.5"), service("svc-lake-sync", "10.12.9.6")
    bot = service("svc-support-assistant", "10.12.9.7")
    s.working_week([admin, admin2, *staff])
    s.working_week([traveller], range(3))

    _backups(s, backup)
    planned = _changes(s, admin, admin2)
    _travel(s, traveller, seller)
    _services(s, etl, bot, [desk, designer, dev, seller])
    _help_desk(s, desk, seller, designer)
    _software(s, admin, desk, dev, designer)
    _many_files(s, dev, admin, desk)
    _builds(s)
    _sales(s, seller, desk, traveller)
    hypervisor_routine(
        s, [admin, admin2], "10.31.0.10", range(7), vcenter="vcsa-hq", hosts=("esx-hq-01",)
    )
    for n, (reference, name, kind) in enumerate(  # two people start
        (("contractor-55", "Tim Aldous", "contractor"), ("employee-210", "Rosa Vint", "employee"))
    ):
        s.registered(
            s.at(n, "09:05"), reference, name, kind=kind, country="GB",
            device_fingerprint=f"{n + 11:032x}", phone_fingerprint=f"{n + 21:032x}",
            payment_fingerprint=f"{n + 31:032x}", resume_fingerprint=f"{n + 41:032x}",
        )  # fmt: skip

    result = s.result(
        [*people, backup, etl, bot],
        {"rules": [], "incident": None},
        lists={
            "approved_changes": planned,
            "maintenance_windows": [ListEntry(backup.login)],
            "approved_remote_tools": [ListEntry("teamviewer")],
            "trusted_domains": [
                ListEntry("corp.example"),
                ListEntry("backup-vault.example"),
                ListEntry("printshop.example"),
            ],
        },
        roles=[s.role(admin, "Super Administrator"), s.role(admin2, "AdministratorAccess")],
        assets=hypervisor_assets(("vcsa-hq", "esx-hq-01"), "hypervisor-01"),
        integrations=[
            {
                "source": "salesforce",
                "external_id": "ledger-sync",
                "vendor": "Ledgerline",
                "name": "Ledger Sync",
                "kind": "oauth_app",
                "owner": "finance",
                "granted_by": "admin",
                "granted_at": start - timedelta(days=300),
                "last_used": start - timedelta(hours=1),
                "usage_known": True,
                "enabled": True,
                "scopes": ["crm.read"],
            }
        ],
    )
    ids = {i.external_id: i.id for i in result.identities}
    for who, key, age in ((admin2, _ADMIN_KEY, 41), (backup, _BACKUP_KEY, 60), (etl, _ETL_KEY, 75)):
        result.credentials.append(
            Credential(
                id=next_id(), identity_id=ids[who.email], credential_id=key, type="access_key",
                issued_at=start - timedelta(days=age), last_used=start - timedelta(hours=2),
                usage_known=True, synthetic=True,
            )
        )  # fmt: skip
    return result


_ADMIN_KEY, _BACKUP_KEY, _ETL_KEY = (
    "AKIAEXAMPLE0000ADMIN", "AKIAEXAMPLE000BACKUP", "AKIAEXAMPLE00000ETL9",
)  # fmt: skip


def _backups(s: Scene, backup: Person) -> None:
    """Every night: a snapshot of the volumes and the database, the archive of the file server
    sent to another site, and what is older than thirty days thrown away."""
    for day in range(7):
        for minute, action, target in (
            (0, "create_snapshot", ("ec2_volume", "vol-files")),
            (3, "create_db_snapshot", ("db_instance", "crm")),
            (40, "delete_snapshot", ("ec2_snapshot", f"snap-files-{day:02d}")),
            (41, "delete_db_snapshot", ("db_snapshot", f"crm-{day:02d}")),
            (42, "delete_recovery_point", ("recovery_point", f"rp-{day:02d}")),
        ):
            s.cloud(
                s.at(day, "01:00") + timedelta(minutes=minute), backup, action, target,
                key=_BACKUP_KEY, ip="192.0.2.121",
            )  # fmt: skip
        host, archive = "SRV-BACKUP-HQ", f"E:\\Backup\\files-{day}.zip"
        tool = "C:\\Program Files\\Backup Suite\\backup.exe"
        s.process(
            s.at(day, "02:00"), backup, tool, "backup.exe --job nightly --compress",
            "C:\\Windows\\System32\\svchost.exe", device=host, integrity="High",
        )  # fmt: skip
        s.file(s.at(day, "02:35"), backup, archive, image=tool, device=host)
        s.web(
            s.at(day, "02:41"), backup, "https://eu.backup-vault.example/v1/objects", "put",
            sent=18 * GB, received=500, kind="application/zip", ip="10.12.9.5",
        )  # fmt: skip
        old = f"E:\\Backup\\files-old-{day}.zip"
        s.file(s.at(day, "03:30"), backup, old, "file_delete", image=tool, device=host)


def _changes(s: Scene, admin: Person, admin2: Person) -> list[ListEntry]:
    """Tuesday evening is change night: CHG-1042 and CHG-1043, both approved."""
    night = s.at(1, "21:30")
    s.login(night + timedelta(minutes=2), admin, app="Okta Admin Console")
    new_admin = Person("ben.carver.adm", "10.12.1.12", LEEDS, _OFFICE_IP)
    ticket: dict[str, Any] = {"device": admin.device, "change_ticket": "CHG-1042"}
    s.idp(night + timedelta(minutes=30), admin, "user_lifecycle_create", new_admin, **ticket)
    s.idp(
        night + timedelta(minutes=32), admin, "user_account_privilege_grant", new_admin,
        role="Read Only Administrator", **ticket,
    )  # fmt: skip
    # The other administrator gives the reporting role the policy it needs, and patches the host.
    s.cloud(
        night + timedelta(minutes=40), admin2, "attach_role_policy", ("iam_role", "reporting"),
        key=_ADMIN_KEY, change_ticket="CHG-1043",
    )  # fmt: skip
    s.hypervisor(night + timedelta(minutes=50), admin2.windows, "login", "vcsa-hq", ip="10.31.0.10")
    s.hypervisor(
        night + timedelta(minutes=70), admin2.windows, "host_config_changed", "esx-hq-01",
        message="Host profile applied",
    )  # fmt: skip
    for day in range(5):  # daily work of an administrator
        s.cloud(
            s.at(day, "10:05"), admin2, "describe_instances", ("service", "ec2.amazonaws.com"),
            key=_ADMIN_KEY,
        )  # fmt: skip
        for n, host in enumerate(("SRV-DC-HQ", "SRV-FILE-HQ", "SRV-BACKUP-HQ")):
            s.login(
                s.at(day, "08:40") + timedelta(minutes=9 * n), admin, app=host, device=host,
                ip=admin.ip,
            )  # fmt: skip
    return [s.planned(admin.windows, night, 3), s.planned(admin2.email, night, 3)]


def _travel(s: Scene, traveller: Person, seller: Person) -> None:
    """Kai flies to Osaka on Wednesday night. Omar takes his laptop home."""
    abroad: dict[str, Any] = {"ip": "198.51.100.77", "place": OSAKA}
    s.login(s.at(2, "15:30"), traveller)
    s.login(s.at(3, "09:10"), traveller, travel_notice=True, **abroad)
    s.login(s.at(3, "23:55"), traveller, **abroad)
    s.login(s.at(4, "08:30"), traveller, app="CRM", **abroad)
    # Same laptop, same session, another network: what working from home looks like.
    session = "idx-omar-evening"
    s.login(s.at(3, "15:40"), seller, session=session)
    s.idp(
        s.at(3, "19:25"), seller, "user_authentication_sso", ("AppInstance", "Mail"),
        device=seller.device, session=session, ip="203.0.113.211",
    )  # fmt: skip


def _services(s: Scene, etl: Person, bot: Person, users: list[Person]) -> None:
    """A data job every hour, an integration that syncs, and an assistant that is used."""
    ledger = Actor(id="ledger-sync", type=ActorType.MACHINE, name="ledger-sync")
    for hour in range(7 * 24):
        when = s.start + timedelta(hours=hour)
        busy = 7 <= hour % 24 < 19 and hour // 24 < 5
        for n in range(3):
            s.cloud(
                when + timedelta(minutes=4 + n), etl, "get_object", ("s3_bucket", "corp-lake"),
                key=_ETL_KEY, ip="192.0.2.122",
            )  # fmt: skip
        s.saas(
            when + timedelta(minutes=20), ledger, "crm_records_read", ("object", "Invoice"),
            records=s.rng.randrange(60, 200) * (2 if busy else 1), scope="crm.read",
            ip="198.51.100.20", place=DENVER,
        )  # fmt: skip
        for _ in range(3 if busy else 1):
            s.prompt(
                when + timedelta(minutes=s.rng.randrange(60)), bot,
                "Suggest an answer to this customer question", s.rng.randrange(600, 1_900),
                app="support-assistant",
            )  # fmt: skip
    for day in range(5):
        for who in users:
            for _ in range(2):
                text, tokens = s.rng.choice(_PROMPTS)
                s.prompt(
                    s.at(day, "08:45") + timedelta(minutes=s.rng.randrange(480)), who, text,
                    tokens + s.rng.randrange(150),
                )  # fmt: skip


def _help_desk(s: Scene, desk: Person, seller: Person, designer: Person) -> None:
    """A forgotten password after a long weekend, a new phone, and typing mistakes."""
    for n in range(4):
        s.login(s.at(0, "07:02") + timedelta(seconds=25 * n), seller, ok=False)
    s.helpdesk(s.at(0, "07:15"), desk, "password_reset", seller, "INC-4401")
    s.idp(s.at(0, "07:15"), desk, "user_account_reset_password", seller, device=desk.device)
    s.login(s.at(0, "07:18"), seller)
    s.helpdesk(s.at(3, "11:40"), desk, "mfa_reset", designer, "INC-4460")
    s.idp(s.at(3, "11:40"), desk, "user_mfa_factor_reset_all", designer, device=desk.device)
    s.login(s.at(3, "11:52"), designer)
    s.idp(s.at(4, "08:15"), designer, "user_mfa_okta_verify_deny_push", ok=False)
    s.login(s.at(4, "08:16"), designer)


def _software(s: Scene, admin: Person, desk: Person, dev: Person, designer: Person) -> None:
    """Updates from the vendors, a portal of our own, a remote tool that is allowed, and files
    that are packed and sent to people who asked for them."""
    exe = "application/x-msdownload"
    update = "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe"
    for n, who in enumerate((admin, desk, dev, designer)):
        when = s.at(2, "12:05") + timedelta(minutes=11 * n)
        s.web(
            when, who, "https://dl.google.com/release2/chrome/updater.exe", kind=exe,
            received=95 * MB,
        )  # fmt: skip
        s.process(
            when + timedelta(minutes=2), who, update, "GoogleUpdate.exe /ua", integrity="High"
        )
        s.installed(when + timedelta(minutes=3), who, "Google Chrome", "Google LLC")
    s.web(  # an administrator fetches a tool from where it is made, and runs it
        s.at(0, "10:30"), admin, "https://download.sysinternals.com/files/ProcessExplorer.zip",
        kind="application/zip", received=3 * MB,
    )  # fmt: skip
    tools = "C:\\Users\\frida.holt\\Downloads\\"
    s.process(s.at(0, "10:33"), admin, f"{tools}procexp64.exe", "procexp64.exe", integrity="High")
    s.web(
        s.at(3, "09:50"), admin, "https://software.corp.example/packages/vpn-client.exe",
        kind=exe, received=60 * MB,
    )  # fmt: skip
    s.process(
        s.at(3, "09:52"), admin, f"{tools}vpn-client.exe", "vpn-client.exe /S", integrity="High"
    )
    s.installed(s.at(1, "13:20"), desk, "TeamViewer 15", "TeamViewer Germany GmbH")
    s.process(
        s.at(1, "13:25"), desk, "C:\\Program Files\\TeamViewer\\TeamViewer.exe", "TeamViewer.exe"
    )
    script = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    s.web(s.at(2, "13:58"), dev, "https://docs.vendor.example/powershell/files")
    s.process(s.at(2, "14:01"), dev, script, "powershell.exe -File C:\\Work\\build.ps1")

    # The brochure for the printer, whom the company works with, and a zip to a customer's portal.
    s.file(s.at(1, "15:02"), designer, "C:\\Users\\lucy.tran\\Work\\brochure.zip")
    s.web(
        s.at(1, "15:09"), designer, "https://upload.printshop.example/jobs", "post",
        sent=210 * MB, received=900, kind="application/zip",
    )  # fmt: skip
    s.file(s.at(3, "16:10"), dev, "C:\\Work\\logs-for-support.zip")
    s.web(
        s.at(3, "16:16"), dev, "https://support.vendor.example/tickets/881/files", "post",
        sent=6 * MB, received=700, kind="application/zip",
    )  # fmt: skip
    s.web(  # a video call: a lot of data out, and no archive before it
        s.at(4, "13:00"), desk, "meet.example:443", "connect", sent=640 * MB, received=880 * MB
    )
    s.idp(
        s.at(4, "10:10"), dev, "app_oauth2_as_consent_grant", "Room Booking",
        scopes="openid profile email", device=dev.device,
    )  # fmt: skip


def _many_files(s: Scene, dev: Person, admin: Person, seller: Person) -> None:
    """One program that writes many files in a few minutes: an archive that is unpacked, a build,
    and payslips that are encrypted one by one before they are mailed. The last one writes a new
    ending behind each name, exactly as ransomware does."""
    zipper, node = "C:\\Program Files\\7-Zip\\7zG.exe", "C:\\Program Files\\nodejs\\node.exe"
    gpg = "C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe"
    for clock, who, image, count, every, path in (
        ("11:05", dev, zipper, 60, 1, "C:\\Work\\sdk\\include\\part_{n}.h"),
        ("11:31", dev, node, 50, 2, "C:\\Work\\shop\\dist\\chunk-{n}.js"),
        ("15:20", admin, zipper, 40, 2, "D:\\Restore\\2026-02\\invoice-{n}.pdf"),
        ("16:40", seller, gpg, 25, 7, "C:\\Payroll\\2026-02\\payslip-{n}.pdf.gpg"),
    ):
        for n in range(count):
            when = s.at(2, clock) + timedelta(seconds=every * n)
            s.file(when, who, path.format(n=n), image=image)


def _builds(s: Scene) -> None:
    npm = "registry.npmjs.org"
    for day in range(5):
        for n, project in enumerate(("shop", "ledger")):
            when = s.at(day, f"{9 + 3 * n:02d}:30")
            s.build(
                when, f"build/{project}", "package_install_script", "esbuild", version="0.21.5",
                spawned_process="node", device=f"runner-hq-{n + 1}",
            )  # fmt: skip
            s.build(
                when + timedelta(minutes=1), f"build/{project}", "package_install_script",
                "bcrypt", version="5.1.1", spawned_process="node-gyp", destination=npm,
                device=f"runner-hq-{n + 1}",
            )  # fmt: skip
    s.build(
        s.at(2, "11:20"), "shop", "dependency_added", "date-fns", ecosystem="npm",
        version="3.6.0", registry=npm, install_script=False,
    )  # fmt: skip


def _sales(s: Scene, *readers: Person) -> None:
    """People read customer records every day, and once a month somebody exports the report."""
    for day in range(5):
        for who in readers:
            abroad = who.login == "kai.sommer" and day >= 3
            for _ in range(s.rng.randrange(3, 7)):
                s.saas(
                    s.at(day, "08:30") + timedelta(minutes=s.rng.randrange(450)), who.saas,
                    "crm_records_read", ("object", "Account"), records=s.rng.randrange(10, 80),
                    ip="198.51.100.77" if abroad else who.office, device=who.device,
                )  # fmt: skip
    s.saas(
        s.at(3, "14:00"), readers[0].saas, "bulk_export", ("report", "Monthly pipeline"),
        records=380, ip=readers[0].office, device=readers[0].device,
    )  # fmt: skip
