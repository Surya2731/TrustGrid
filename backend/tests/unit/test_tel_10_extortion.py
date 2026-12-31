"""TEL-10: data staged and sent out, backups deleted, extortion without encryption."""

import pytest
from rule_helpers import MB, T0, at, ev, fire, process, web

from trustgrid.detect.engine import DetectEvent
from trustgrid.detect.lists import ListEntry


def archive(who: str = "CORP\\ann", path: str = "C:\\Temp\\finance.7z") -> DetectEvent:
    return ev(
        T0, "file_create", who, source_type="endpoint", device_id="ws-ann", target_id=path,
        outcome="unknown",
    )  # fmt: skip


def upload(minutes: float, size: object, who: str = "ann", host: str = "drop.example.net"):  # type: ignore[no-untyped-def]
    return web(at(minutes=minutes), "put", f"https://{host}/u", who, bytes_sent=size)


# T01: staging, then exfiltration ---------------------------------------------------------------
def test_tel_10_t01_an_archive_then_a_large_upload_fires() -> None:
    events = [archive(), upload(30, 150 * MB)]

    (alert,) = fire("DR-014", events)

    assert (alert.entity, alert.severity, alert.tactic) == ("ann", "high", "exfiltration")
    assert alert.all_event_ids == tuple(e.id for e in events)  # endpoint and proxy, one account


def test_tel_10_t01_many_small_uploads_add_up() -> None:
    parts = [upload(n, 11 * MB) for n in range(1, 11)]

    (alert,) = fire("DR-014", [archive(), *parts])

    assert alert.fired_at == parts[9].ts  # 110 MB
    assert fire("DR-014", [archive(), *parts[:9]]) == []  # 99 MB


def test_tel_10_t01_archives_made_meanwhile_do_not_start_the_count_again() -> None:
    second = ev(
        at(minutes=20), "file_create", "CORP\\ann", source_type="endpoint",
        target_id="C:\\Temp\\finance.7z.001",
    )  # fmt: skip

    assert fire("DR-014", [archive(), upload(10, 60 * MB), second, upload(30, 60 * MB)])


@pytest.mark.parametrize(
    "command",
    [
        process(T0, "C:\\Tools\\7z.exe", "7z.exe a -pX out.7z C:\\Finance"),
        process(T0, "C:\\x\\Rar.exe", "rar.exe a -hpX out.rar D:\\hr"),
        process(T0, "C:\\w\\powershell.exe", "powershell Compress-Archive C:\\f out.zip"),
    ],
    ids=["7z", "rar", "powershell"],
)
def test_tel_10_t01_an_archive_made_with_a_command(command: DetectEvent) -> None:
    assert fire("DR-014", [command, upload(30, 150 * MB)])


@pytest.mark.parametrize(
    "events",
    [
        [archive(), upload(30, 20 * MB)],  # an ordinary attachment
        [upload(-30, 150 * MB), archive()],  # the wrong way round
        [archive(), upload(5 * 60, 150 * MB)],  # five hours later
        [archive(), upload(30, 150 * MB, who="bob")],  # somebody else
        [archive(path="C:\\Temp\\notes.txt"), upload(30, 150 * MB)],
        [archive(who="NT AUTHORITY\\SYSTEM"), upload(30, 150 * MB, who="system")],  # nobody
        [archive(), upload(30, "lots")],
        [archive(), upload(30, -150 * MB)],
        [archive(), upload(30, float("inf"))],
        [archive(), upload(30, None)],
        [process(T0, "7z.exe", "7z.exe x in.7z"), upload(30, 150 * MB)],  # unpacked, not packed
    ],
)
def test_tel_10_t01_near_misses(events: list[DetectEvent]) -> None:
    assert fire("DR-014", events) == []


def test_tel_10_t01_uploads_to_a_trusted_domain_are_left_alone() -> None:
    events = [archive(), upload(30, 150 * MB, host="files.corp.example")]

    assert fire("DR-014", events)
    assert fire("DR-014", events, trusted_domains=["corp.example"]) == []
    assert fire("DR-014", events, trusted_domains=["rp.example"])  # not the end of a word


# T02: backups ----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "command",
    [
        "vssadmin.exe Delete Shadows /all /quiet",
        "cmd.exe /c vssadmin  delete   shadows /for=C:",
        "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB",
        "wmic SHADOWCOPY delete /nointeractive",
        "powershell Get-WmiObject Win32_ShadowCopy | Remove-WmiObject",
        "wbadmin delete catalog -quiet",
        "bcdedit /set {default} recoveryenabled No",
        "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
    ],
)
def test_tel_10_t02_removing_recovery_on_a_computer_is_critical(command: str) -> None:
    (alert,) = fire("DR-015", [process(T0, "x.exe", command, who="NT AUTHORITY\\SYSTEM")])

    assert (alert.severity, alert.tactic) == ("critical", "impact")


def cloud(action: str, who: str = "ann", **more: object) -> DetectEvent:
    return ev(T0, action, who, source_type="cloud_audit", **more)


@pytest.mark.parametrize(
    "action",
    ["delete_snapshot", "delete_db_snapshot", "delete_backup_vault", "delete_recovery_point"],
)
def test_tel_10_t02_deleting_cloud_backups_is_critical(action: str) -> None:
    (alert,) = fire("DR-015", [cloud(action)])

    assert alert.severity == "critical"
    assert fire("DR-015", [cloud(action, outcome="failure")]) == []  # it was refused


@pytest.mark.parametrize(
    "command",
    ["vssadmin list shadows", "wbadmin start backup", "bcdedit /enum", "wmic os get name"],
)
def test_tel_10_t02_looking_at_backups_is_not_deleting_them(command: str) -> None:
    assert fire("DR-015", [process(T0, "x.exe", command)]) == []


# T03: extortion without encryption. This is the signal; labelling the incident is TEL-04's part --
@pytest.mark.parametrize(
    "path",
    [
        "C:\\Users\\ann\\Desktop\\HOW_TO_DECRYPT.txt",
        "C:\\Finance\\YOUR_DATA_HAS_BEEN_TAKEN.html",
        "/srv/share/ransom_note.txt",
        "D:\\We_Have_Your_Data.hta",
        "D:\\Shares\\HOW_TO_RESTORE_FILES.txt",
        "D:\\Shares\\How To Recover Your Files.txt",
        "C:\\README_FOR_DECRYPT.txt",
        "C:\\RECOVER-FILES.txt",
        "C:\\Restore-My-Files.txt",
        "C:\\how_to_back_files.html",
        "C:\\!!!READ_ME_TO_DECRYPT!!!.txt",
    ],
)
def test_tel_10_t03_an_extortion_note_and_the_exfiltration_are_two_alerts(path: str) -> None:
    note = ev(
        at(hours=2), "file_create", "CORP\\ann", source_type="endpoint", device_id="ws-ann",
        target_id=path, outcome="unknown",
    )  # fmt: skip
    events = [archive(), upload(30, 150 * MB), note]

    (left,) = fire("DR-014B", events)
    (sent,) = fire("DR-014", events)

    assert (left.tactic, left.technique[:5], left.severity) == ("impact", "T1657", "high")
    assert sent.tactic == "exfiltration"
    assert fire("DR-015", events) == []  # nothing else was destroyed
    assert fire("DR-031", events) == []  # and nothing was encrypted


@pytest.mark.parametrize(
    "path",
    [
        "C:\\Docs\\how_to_restore_database.txt",
        "C:\\Policies\\ransomware_response_plan.docx",
        "C:\\Policies\\ransomware_policy.txt",
        "C:\\App\\readme.txt",
        "C:\\Docs\\restore_guide.docx",
        "C:\\Docs\\how_to_restore_files_from_backup.docx",
        "C:\\Docs\\how_to_recover_a_password.txt",
        "C:\\App\\recovery.txt",
        "C:\\App\\decrypt.py",
        "C:\\ransom_note\\holiday.jpg",
    ],
)
def test_tel_10_t03_ordinary_files_are_not_notes(path: str) -> None:
    event = ev(T0, "file_create", source_type="endpoint", device_id="ws-ann", target_id=path)

    assert fire("DR-014B", [event]) == []


# T04: a planned rotation -----------------------------------------------------------------------
def test_tel_10_t04_a_backup_rotation_in_its_maintenance_window_is_quiet() -> None:
    rotation = [
        cloud("delete_snapshot", "svc-backup"),
        cloud("delete_recovery_point", "svc-backup"),
    ]
    window = ListEntry("svc-backup", starts_at=at(hours=-1), ends_at=at(hours=1))

    assert fire("DR-015", rotation, maintenance_windows=[window]) == []

    assert fire("DR-015", rotation)  # no window
    assert fire("DR-015", [cloud("delete_snapshot", "ann")], maintenance_windows=[window])
    over = ListEntry("svc-backup", starts_at=at(hours=-3), ends_at=at(hours=-2))
    assert fire("DR-015", rotation, maintenance_windows=[over])


def test_tel_10_t04_a_window_can_be_for_a_machine() -> None:
    event = process(T0, "x.exe", "wbadmin delete backup", device_id="BK-01.corp.example")

    assert fire("DR-015", [event], maintenance_windows=["bk-01"]) == []
    assert fire("DR-015", [event], maintenance_windows=["bk-0"])
    assert fire("DR-015", [event], maintenance_windows=[ListEntry("corp\\ann", scope="bk-02")])
    assert fire("DR-015", [event], maintenance_windows=[ListEntry("ann", scope="bk-01")]) == []


def test_tel_10_t04_logins_of_two_domains_are_not_mixed_up() -> None:
    event = cloud("delete_snapshot", "ann@partner.example")

    assert fire("DR-015", [event], maintenance_windows=["ann@corp.example"])
    assert fire("DR-015", [event], maintenance_windows=["ann@partner.example"]) == []
