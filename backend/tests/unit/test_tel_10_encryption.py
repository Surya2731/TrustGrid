"""TEL-10: files encrypted for ransom (DR-031), and the honest programs that write many files."""

from collections.abc import Callable

import pytest
from rule_helpers import at, ev, fire

from trustgrid.detect.engine import DetectEvent
from trustgrid.detect.lists import ListEntry
from trustgrid.detect.names import odd_ending

LOCKER = "C:\\ProgramData\\svc.exe"


def written(
    names: Callable[[int], str], files: int = 60, *, apart: float = 2, image: str | None = LOCKER,
    host: str | None = "SRV-FILE-01", action: str = "file_create",
) -> list[DetectEvent]:  # fmt: skip
    """That many files, `apart` seconds from each other, as Sysmon logs them."""
    return [
        ev(
            at(seconds=apart * n), action, "CORP\\ann", source_type="endpoint", device_id=host,
            target_type="file", target_id=names(n), outcome="unknown", attributes={"image": image},
        )
        for n in range(files)
    ]  # fmt: skip


@pytest.mark.parametrize(
    "name",
    [
        "D:\\Shares\\Finance\\ledger-{}.xlsx.locked",
        "D:\\Shares\\Finance\\ledger-{}.xlsx.k3x9q",  # an ending nobody has seen before
        "D:\\Shares\\offer {}.docx.id[1A2B-3344].[mail@example.net].eight",
        "D:\\Shares\\plan-{}.pdf.[mail@example.net]",
        "/srv/share/photo-{}.JPG.LockBit",
        "D:\\Shares\\{}f8a91c.encrypted",  # the name is gone, the ending is a usual one
        "/vmfs/volumes/ds1/vm{}/disk.vmdk.akira",
    ],
)
def test_tel_10_many_files_with_one_unusual_ending_fire(name: str) -> None:
    events = written(name.format)

    (alert,) = fire("DR-031", events)

    assert (alert.severity, alert.tactic, alert.technique[:5]) == ("critical", "impact", "T1486")
    assert alert.entity.startswith("SRV-FILE-01 svc.exe .")
    assert alert.fired_at == events[19].ts  # long before the last one


def test_tel_10_renaming_counts_as_well_and_a_log_without_the_program_too() -> None:
    assert fire("DR-031", written("D:\\a\\{}.docx.locked".format, action="file_rename"))
    assert fire("DR-031", written("D:\\a\\{}.docx.locked".format, image=None))


HONEST: dict[str, Callable[[int], str]] = {
    "documents": "C:\\Users\\ann\\Documents\\report-{}.docx".format,
    "unpacking source code": "C:\\src\\api\\message{}.proto".format,
    "unpacking an unknown program": "C:\\Games\\x\\level{}.pak3".format,
    "a build": "C:\\src\\out\\file{}.cpp.obj".format,
    "a build with odd endings": "C:\\src\\out\\file{}.cpp.tlog2".format,
    "source maps": "C:\\src\\dist\\chunk{}.js.map".format,
    "a backup": "E:\\Backup\\ledger-{}.xlsx.gz".format,
    "a backup that encrypts": "E:\\Backup\\ledger-{}.xlsx.gpg".format,
    "copies": "E:\\Copy\\ledger-{}.xlsx.bak".format,
    "a photo import": "C:\\Photos\\DSC_{:04d}.ARW".format,
    "photo side files": "C:\\Photos\\DSC_{:04d}.jpg.xmp".format,
    "office temporary files": "C:\\Users\\ann\\~WRD{:04d}.tmp".format,
    "office saving": "C:\\Users\\ann\\report{}.docx~RF1a2b.TMP".format,
    "office lock files": "C:\\Users\\ann\\~$report{}.docx".format,
    "temporary names that all differ": "C:\\Sync\\report.docx.sb-{:08x}".format,
    "downloads": "C:\\Users\\ann\\Downloads\\film{}.mp4.crdownload".format,
    "recent documents": "C:\\Users\\ann\\Recent\\report{}.docx.lnk".format,
    "logs in turn": "C:\\Logs\\service.txt.{}".format,
    "no ending": "C:\\cache\\{:032x}".format,
    "checksums": "C:\\Release\\app{}.zip.sha256".format,
}


@pytest.mark.parametrize("what", HONEST)
def test_tel_10_honest_programs_that_write_many_files_are_quiet(what: str) -> None:
    assert fire("DR-031", written(HONEST[what], 300, apart=0.5)) == []


def test_tel_10_near_misses_of_encryption() -> None:
    locked = "D:\\a\\{}.docx.locked".format

    assert fire("DR-031", written(locked, 19)) == []
    assert fire("DR-031", written(locked, 60, apart=60)) == []  # one a minute
    assert fire("DR-031", written(lambda _: "D:\\a\\1.docx.locked")) == []  # the same file
    assert fire("DR-031", written(locked, action="file_delete")) == []  # being cleaned up
    assert fire("DR-031", written(locked, host=None)) == []
    three = [
        event
        for n, end in enumerate(("aaa", "bbb", "ccc"))
        for event in written(f"D:\\{n}\\{{}}.docx.{end}".format, 15)
    ]
    assert fire("DR-031", three) == []  # three endings, none of them many times
    hosts = [e for n in range(4) for e in written(locked, 10, host=f"ws-{n}")]
    assert fire("DR-031", hosts) == []


def test_tel_10_a_planned_encryption_is_quiet() -> None:
    events = written("D:\\a\\{}.docx.enc".format)
    window = {"starts_at": at(hours=-1), "ends_at": at(hours=1)}

    assert fire("DR-031", events)
    assert fire("DR-031", events, maintenance_windows=[ListEntry("srv-file-01", **window)]) == []
    assert fire("DR-031", events, maintenance_windows=[ListEntry("corp\\ann", **window)]) == []


def test_tel_10_names_that_were_kept_are_not_seen() -> None:
    """The known weak spot, written down: the files keep their names, only the content changes."""
    assert fire("DR-031", written("D:\\Shares\\ledger-{}.xlsx".format)) == []


@pytest.mark.parametrize(
    "path",
    ["", ".", "..", "...", "a.", ".locked", "C:\\", "a.docx.", "a." + "x" * 300, "\x00.\x00"],
)
def test_tel_10_odd_names_have_no_odd_ending(path: str) -> None:
    assert odd_ending(path) is None
