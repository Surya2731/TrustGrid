"""SC-03, SC-04, SC-09 and SC-11: a workstation is the way in or the way out.

Command lines are what such an event looks like in a log. The encoded one decodes to a sentence
that says it is an example.
"""

import base64
from datetime import datetime, timedelta
from typing import Any

from trustgrid.datagen.scenarios_kit import (
    BERLIN,
    BUCHAREST,
    GB,
    LEEDS,
    MB,
    SAO_PAULO,
    NextId,
    Person,
    ScenarioResult,
    Scene,
    service,
)
from trustgrid.detect.lists import ListEntry
from trustgrid.schemas.identity import Identity

_POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
_ENCODED = base64.b64encode("Synthetic example, not a command.".encode("utf-16-le")).decode()
_ZIP = "C:\\Program Files\\7-Zip\\7z.exe"
_EXE = "application/x-msdownload"
_AGENT = "C:\\Program Files\\Endpoint Manager\\agent.exe"


def _managed_scripts(s: Scene, who: Person, days: range) -> None:
    """The device management agent runs encoded scripts every morning, as such tools do."""
    system = service("system", who.ip)
    for day in days:
        s.process(
            s.at(day, "06:30"), system, _POWERSHELL,
            f"powershell.exe -NonInteractive -EncodedCommand {_ENCODED}", _AGENT,
            device=who.device, integrity="System",
        )  # fmt: skip


def sc03_clickfix(start: datetime, next_id: NextId, _identities: list[Identity]) -> ScenarioResult:
    """A fake "prove you are human" page has an employee paste a command. An infostealer takes
    her browser session, her password and her cloud key, which are used from somewhere else."""
    s = Scene(start, next_id, "SC-03")
    lena = Person("lena.fox", "10.3.1.11", BERLIN, "192.0.2.30")
    staff = [
        Person(name, f"10.3.1.{20 + n}", BERLIN, "192.0.2.30")
        for n, name in enumerate(("paul.weiss", "mira.sand", "otto.lange"))
    ]
    s.working_week([lena, *staff])
    for who in (lena, staff[0]):
        _managed_scripts(s, who, range(5))
    lena_key = "AKIAEXAMPLE00000LENA"
    for day in range(4):  # she is a developer
        for clock in ("10:20", "15:05"):
            s.cloud(s.at(day, clock), lena, "get_object", ("s3_bucket", "corp-dev"), key=lena_key)
    # A colleague reads about a program and starts PowerShell himself, as he does most days.
    s.web(s.at(2, "11:02"), staff[2], "https://docs.vendor.example/powershell/modules")
    s.process(s.at(2, "11:06"), staff[2], _POWERSHELL, "powershell.exe -File C:\\Tools\\report.ps1")

    day = 3
    session = "idx-lena-day"
    s.login(s.at(day, "08:05"), lena, session=session)
    page = "https://secure-docs-verify.example/check"
    s.web(s.at(day, "10:14"), lena, page, attack=True)
    s.web(s.at(day, "10:14"), lena, f"{page}/step2.js", kind="text/javascript", attack=True)
    s.process(
        s.at(day, "10:15"), lena, _POWERSHELL,
        f"powershell.exe -w hidden -EncodedCommand {_ENCODED}", attack=True,
    )  # fmt: skip
    s.connection(s.at(day, "10:15"), lena, "198.51.100.33", _POWERSHELL, attack=True)
    temp = "C:\\Users\\lena.fox\\AppData\\Local\\Temp\\"
    s.file(s.at(day, "10:16"), lena, f"{temp}upd.exe", image=_POWERSHELL, attack=True)
    s.process(s.at(day, "10:16"), lena, f"{temp}upd.exe", "upd.exe", _POWERSHELL, attack=True)
    s.file(s.at(day, "10:18"), lena, f"{temp}c.dat", image=f"{temp}upd.exe", attack=True)
    s.connection(s.at(day, "10:19"), lena, "198.51.100.33", f"{temp}upd.exe", attack=True)

    # In the afternoon her logs are for sale, and bought.
    s.login(s.at(day, "14:20"), lena, app="CRM")
    intruder: dict[str, Any] = {"ip": "203.0.113.90", "attack": True}
    s.idp(  # the stolen cookie still works: no sign-in, no MFA
        s.at(day, "14:41"), lena, "user_authentication_sso", ("AppInstance", "Mail"),
        device="fp-51c2", session=session, place=SAO_PAULO, **intruder,
    )  # fmt: skip
    s.login(s.at(day, "14:52"), lena, app="AWS", device="fp-51c2", place=SAO_PAULO, **intruder)
    for minute, action, target in (
        (3, "get_caller_identity", ("service", "sts.amazonaws.com")),
        (4, "list_buckets", ("service", "s3.amazonaws.com")),
        (8, "get_object", ("s3_bucket", "corp-dev")),
        (9, "get_object", ("s3_bucket", "corp-dev")),
        (12, "list_secrets", ("service", "secretsmanager.amazonaws.com")),
    ):
        s.cloud(
            s.at(day, "14:55") + timedelta(minutes=minute), lena, action, target, key=lena_key,
            **intruder,
        )  # fmt: skip
    return s.result(
        [lena, *staff],
        {
            "rules": ["DR-001", "DR-003", "DR-008", "DR-021"],
            "incident": {
                "count": 1,
                "actor": lena.email,
                # Her browsing is seen by the proxy, whose events are on the network surface.
                "surfaces": ["cloud", "endpoint", "identity", "network"],
            },
        },
        # The breach feed lists her from the moment the stolen logs were published.
        lists={"breached_accounts": [ListEntry(lena.email, starts_at=s.at(day, "14:30"))]},
    )


_SERVERS = ("SRV-DC-01", "SRV-FILE-01", "SRV-FILE-02", "SRV-SQL-01", "SRV-ERP-01", "SRV-BACKUP-01")


def sc04_seo_ransomware(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """A domain administrator installs a tool from a page that a search engine put on top. The
    intruder moves through the servers, takes the data out, deletes the backups and encrypts."""
    s = Scene(start, next_id, "SC-04")
    marcus = Person("marcus.hale", "10.4.1.11", BERLIN, "192.0.2.40")
    vera = Person("vera.dahl", "10.4.1.12", BERLIN, "192.0.2.40")
    staff = [
        Person(name, f"10.4.1.{20 + n}", BERLIN, "192.0.2.40")
        for n, name in enumerate(("nils.berg", "carla.monti", "jan.novak"))
    ]
    s.working_week([marcus, vera, *staff])
    backup = service("svc-backup", "10.4.9.5")
    for day in range(5):  # backups are made and the oldest thrown away, every night
        s.cloud(s.at(day, "01:00"), backup, "create_snapshot", ("ec2_volume", "vol-files"))
        s.cloud(s.at(day, "01:40"), backup, "delete_snapshot", ("ec2_snapshot", f"snap-old-{day}"))
        s.login(s.at(day, "09:05"), marcus, app="SRV-DC-01", device="SRV-DC-01")  # his rounds
        s.login(s.at(day, "09:25"), marcus, app="SRV-BACKUP-01", device="SRV-BACKUP-01")
    # The other administrator updates her tools from where they are published.
    s.web(
        s.at(1, "10:10"), vera, "https://the.earth.li/~sgtatham/putty/latest/w64/putty.exe",
        received=2 * MB, kind=_EXE,
    )  # fmt: skip
    s.process(
        s.at(1, "10:12"), vera, "C:\\Users\\vera.dahl\\Downloads\\putty.exe", "putty.exe",
        integrity="High",
    )  # fmt: skip
    s.process(  # and packs last month's logs, which stay in the house
        s.at(2, "14:00"), vera, _ZIP, '"7z.exe" a D:\\Logs\\2026-02.7z D:\\Logs\\2026-02',
        device="SRV-FILE-01",
    )  # fmt: skip
    s.file(s.at(2, "14:06"), vera, "D:\\Logs\\2026-02.7z", image=_ZIP, device="SRV-FILE-01")

    # Thursday evening, one night from the download to the lock. He stays late to patch servers.
    day = 3
    bad = "https://rvtools-export.example"
    setup = "C:\\Users\\marcus.hale\\Downloads\\RVTools-Setup.exe"
    session = "idx-marcus-evening"
    s.login(s.at(day, "19:20"), marcus, session=session)
    s.web(s.at(day, "19:41"), marcus, f"{bad}/", attack=True)
    s.web(
        s.at(day, "19:42"), marcus, f"{bad}/files/RVTools-Setup.exe", received=9 * MB, kind=_EXE,
        attack=True,
    )  # fmt: skip
    s.file(
        s.at(day, "19:42"), marcus, setup, attack=True,
        image="C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    )  # fmt: skip
    s.process(s.at(day, "19:44"), marcus, setup, "RVTools-Setup.exe", integrity="High", attack=True)
    for clock in ("19:46", "20:46", "21:46", "22:46"):
        s.connection(s.at(day, clock), marcus, "198.51.100.44", setup, attack=True)
    intruder: dict[str, Any] = {"ip": "203.0.113.144", "attack": True}
    s.idp(  # his session, from the intruder's own machine
        s.at(day, "20:55"), marcus, "user_authentication_sso", ("AppInstance", "Admin Console"),
        device="fp-7d10", session=session, place=BUCHAREST, **intruder,
    )  # fmt: skip
    rogue = Person("backup.operator2", "10.4.1.99", BUCHAREST, "203.0.113.144")
    s.idp(
        s.at(day, "21:03"), marcus, "user_lifecycle_create", rogue, device="fp-7d10",
        session=session, place=BUCHAREST, **intruder,
    )  # fmt: skip
    s.idp(
        s.at(day, "21:04"), marcus, "user_account_privilege_grant", rogue, role="Domain Admins",
        device="fp-7d10", session=session, place=BUCHAREST, **intruder,
    )  # fmt: skip

    # From server to server, through his infected workstation.
    inside: dict[str, Any] = {"ip": marcus.ip, "attack": True}
    for n, host in enumerate(_SERVERS):
        s.login(
            s.at(day, "21:40") + timedelta(minutes=4 * n), marcus, app=host, device=host, **inside
        )
    host = "SRV-FILE-01"
    for n, share in enumerate(("Finance", "Patients", "Contracts")):
        when = s.at(day, "22:08") + timedelta(minutes=10 * n)
        s.process(
            when, marcus, _ZIP, f'"7z.exe" a -mhe=on D:\\Perf\\{n}.7z D:\\Shares\\{share}',
            "C:\\Windows\\System32\\cmd.exe", device=host, integrity="High", attack=True,
        )  # fmt: skip
        s.file(
            when + timedelta(minutes=8), marcus, f"D:\\Perf\\{n}.7z", image=_ZIP, device=host,
            attack=True,
        )  # fmt: skip
    for n in range(3):
        s.web(
            s.at(day, "22:40") + timedelta(minutes=11 * n), marcus,
            f"https://drop.filehaven.example/u/{n}.7z", "put", sent=4 * GB, received=400,
            kind="application/octet-stream", ip="10.4.8.21", attack=True,
        )  # fmt: skip

    # Before midnight: nothing to restore from, nothing to look at, then the lock.
    late = s.at(day, "23:16")
    cloud: dict[str, Any] = {"ip": "203.0.113.144", "attack": True}
    s.cloud(late + timedelta(minutes=4), marcus, "stop_logging", ("trail", "org-trail"), **cloud)
    for n in range(4):
        s.cloud(
            late + timedelta(minutes=7 + n), marcus, "delete_snapshot",
            ("ec2_snapshot", f"snap-files-{n}"), **cloud,
        )  # fmt: skip
    s.cloud(
        late + timedelta(minutes=12),
        marcus,
        "delete_backup_vault",
        ("backup_vault", "corp-daily"),
        **cloud,
    )
    system32 = "C:\\Windows\\System32\\"
    for minute, name, command in (
        (15, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet"),
        (16, "wbadmin.exe", "wbadmin.exe delete catalog -quiet"),
        (17, "bcdedit.exe", "bcdedit.exe /set {default} recoveryenabled no"),
        (18, "sc.exe", "sc.exe stop EndpointSensor"),
        (58, "wevtutil.exe", "wevtutil.exe cl Security"),
        (59, "wevtutil.exe", "wevtutil.exe cl System"),
    ):
        s.process(
            late + timedelta(minutes=minute), marcus, f"{system32}{name}", command,
            f"{system32}cmd.exe", device=host, integrity="High", attack=True,
        )  # fmt: skip
    locker = "C:\\ProgramData\\svc.exe"
    for n in range(30):  # thousands in a real case; enough of them here to see the pace
        s.file(
            late + timedelta(minutes=24, seconds=8 * n), marcus,
            f"D:\\Shares\\Finance\\ledger-{n}.xlsx.locked", image=locker, device=host, attack=True,
        )  # fmt: skip
    for n, server in enumerate(_SERVERS[1:4]):
        s.file(
            late + timedelta(minutes=40 + n), marcus,
            "D:\\Shares\\HOW_TO_RESTORE_FILES.txt", image=locker, device=server, attack=True,
        )  # fmt: skip
    return s.result(
        [marcus, vera, *staff, backup],
        {
            "rules": [
                "DR-003", "DR-010", "DR-014", "DR-015", "DR-016", "DR-017", "DR-022", "DR-028",
                "DR-031",
            ],
            "incident": {
                "count": 1,
                "severity": "critical",
                "actor": marcus.email,
                "surfaces": ["cloud", "endpoint", "identity", "network"],
                "label": "ransomware",
                "minutes_to_exfiltration": 178,  # from the download to the first upload
            },
        },
        lists={"maintenance_windows": [ListEntry(backup.login)]},
        roles=[s.role(marcus, "Domain Admins"), s.role(vera, "Domain Admins")],
    )  # fmt: skip


def sc09_fast_exfil(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """From a phished password to the data being gone in 58 minutes: identity, cloud, servers."""
    s = Scene(start, next_id, "SC-09")
    dana = Person("dana.voss", "10.9.1.11", LEEDS, "192.0.2.90")
    staff = [
        Person(name, f"10.9.1.{20 + n}", LEEDS, "192.0.2.90")
        for n, name in enumerate(("ian.frost", "zoe.hart", "ravi.menon"))
    ]
    s.working_week([dana, *staff])
    for day in range(4):  # an engineer: two servers and a few objects a day
        s.login(s.at(day, "10:15"), dana, app="SRV-APP-01", device="SRV-APP-01")
        s.login(s.at(day, "13:40"), dana, app="SRV-APP-02", device="SRV-APP-02")
        s.cloud(s.at(day, "11:00"), dana, "get_object", ("s3_bucket", "corp-builds"))
    # Ian zips the photos of a trade fair and sends them to the printer.
    s.file(s.at(2, "14:10"), staff[0], "C:\\Users\\ian.frost\\Pictures\\fair.zip")
    s.web(
        s.at(2, "14:22"), staff[0], "https://upload.printshop.example/jobs", "post", sent=38 * MB,
        kind="application/zip",
    )  # fmt: skip

    day = 4
    outside: dict[str, Any] = {"ip": "192.0.2.231", "attack": True}
    begin = s.at(day, "11:03")

    def after(minutes: int) -> datetime:
        return begin + timedelta(minutes=minutes)

    s.login(begin, dana, app="VPN", device="fp-90aa", place=BUCHAREST, **outside)
    s.cloud(after(4), dana, "get_caller_identity", ("service", "sts.amazonaws.com"), **outside)
    s.cloud(after(7), dana, "put_user_policy", ("iam_user", dana.login), **outside)
    s.cloud(after(9), dana, "create_access_key", ("iam_user", dana.login), **outside)
    for n in range(6):
        host = f"SRV-APP-0{n + 1}" if n < 4 else f"SRV-DATA-0{n - 3}"
        s.login(after(12 + 3 * n), dana, app=host, device=host, ip="10.9.250.7", attack=True)
    host = "SRV-DATA-01"
    s.process(
        after(31), dana, _ZIP, '"7z.exe" a E:\\tmp\\a.7z E:\\Exports',
        "C:\\Windows\\System32\\cmd.exe", device=host, integrity="High", attack=True,
    )  # fmt: skip
    s.file(after(36), dana, "E:\\tmp\\a.7z", image=_ZIP, device=host, attack=True)
    for n in range(12):
        s.cloud(
            after(38) + timedelta(seconds=20 * n), dana, "get_object",
            ("s3_bucket", "corp-customer-exports"), **outside,
        )  # fmt: skip
    for minute in (45, 52, 58):
        s.web(
            after(minute), dana, "https://transfer.quickdrop.example/up", "post", sent=2 * GB,
            received=300, kind="application/octet-stream", ip="10.9.8.31", attack=True,
        )  # fmt: skip
    return s.result(
        [dana, *staff],
        {
            "rules": ["DR-014", "DR-028", "DR-029"],
            "incident": {
                "count": 1,
                "severity": "critical",
                "actor": dana.email,
                "surfaces": ["cloud", "endpoint", "identity", "network"],
                "minutes_to_exfiltration": 45,
            },
        },
    )


def sc11_data_only_extortion(
    start: datetime, next_id: NextId, _identities: list[Identity]
) -> ScenarioResult:
    """A sales manager's account exports the customer base; it is packed, uploaded and held for
    ransom. Nothing is encrypted and nothing is deleted."""
    s = Scene(start, next_id, "SC-11")
    colin = Person("colin.reyes", "10.11.1.11", LEEDS, "192.0.2.110")
    staff = [
        Person(name, f"10.11.1.{20 + n}", LEEDS, "192.0.2.110")
        for n, name in enumerate(("hanna.vogel", "luis.ortega", "beth.nolan"))
    ]
    s.working_week([colin, *staff])
    for day in range(5):  # everybody in sales reads customer records, some days more than others
        for who in (colin, *staff):
            for _ in range(s.rng.randrange(3, 7)):
                s.saas(
                    s.at(day, "08:30") + timedelta(minutes=s.rng.randrange(480)), who.saas,
                    "crm_records_read", ("object", s.rng.choice(("Account", "Contact", "Lead"))),
                    records=s.rng.randrange(5, 60), ip=who.office, device=who.device,
                )  # fmt: skip
    s.saas(  # the quarter's report, a planned export of moderate size
        s.at(3, "15:10"), staff[0].saas, "bulk_export", ("report", "Q1 pipeline"), records=420,
        ip=staff[0].office, device=staff[0].device,
    )  # fmt: skip

    day = 4
    taken: dict[str, Any] = {"ip": "198.51.100.111", "device": "fp-c0de", "attack": True}
    s.login(s.at(day, "12:20"), colin, app="CRM", place=BUCHAREST, **taken)
    for n, (what, records) in enumerate(
        (("Contact", 84_000), ("Account", 31_000), ("Opportunity", 22_500), ("Contract", 9_800))
    ):
        s.saas(
            s.at(day, "12:31") + timedelta(minutes=6 * n), colin.saas, "bulk_export",
            ("object", what), records=records, **taken,
        )  # fmt: skip
    folder = "C:\\Users\\colin.reyes\\AppData\\Local\\Temp\\sync"
    s.process(  # the shares, through a remote session on his own workstation
        s.at(day, "13:05"), colin, _ZIP, f'"7z.exe" a {folder}\\s.7z \\\\files\\sales',
        "C:\\Windows\\System32\\cmd.exe", attack=True,
    )  # fmt: skip
    s.file(s.at(day, "13:21"), colin, f"{folder}\\s.7z", image=_ZIP, attack=True)
    for n in range(4):
        s.web(
            s.at(day, "13:30") + timedelta(minutes=9 * n), colin,
            f"https://box.coldstore.example/r/{n}", "put", sent=1_400 * MB, received=350,
            kind="application/octet-stream", attack=True,
        )  # fmt: skip
    s.file(  # and the demand
        s.at(day, "14:20"), colin, "C:\\Users\\colin.reyes\\Desktop\\WE_HAVE_YOUR_DATA.txt",
        image="C:\\Windows\\System32\\cmd.exe", attack=True,
    )  # fmt: skip
    return s.result(
        [colin, *staff],
        {
            "rules": ["DR-013", "DR-014"],
            "incident": {
                "count": 1,
                "actor": colin.email,
                "surfaces": ["endpoint", "network", "saas"],
                "label": "data_extortion",  # nothing was encrypted
                "minutes_to_exfiltration": 11,  # from the sign-in to the first export
            },
        },
    )
