"""Scenarios played into the demo organizations over the last days (PLT-04, TEL-05).

Each organization has other stories, so that each has something of its own to show. A story is
moved by whole days: what an attacker did at night still happens at night. Its events have the ids
that the Play button gives them, so playing it again there adds nothing.

`LOOSE_ENDS` is not an attack story. It holds small things nothing else in the demo shows: an
account created as an administrator, a note with a threatening name, two candidates with one
resume, a setup from a downloaded disk image, and a tool that gives all files a new ending.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from trustgrid.datagen.generator import run_script
from trustgrid.datagen.scenarios_kit import LEEDS, NextId, Person, ScenarioResult, Scene
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.models import IncidentRecord
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.incidents.cases import CaseService
from trustgrid.scenarios.estate import ids_for, write_events, write_inventory

LOOSE_ENDS = "loose-ends"


@dataclass(frozen=True)
class Story:
    scenario: str
    days_ago: int  # the day of the first attack event
    status: str = "open"  # how far its worst incident was worked
    note: str = ""
    resolution: str = ""


STORIES: dict[str, tuple[Story, ...]] = {
    "Default": (
        Story("SC-01", 2, "investigating",
              "The vendor confirms a break-in on their side. Asked for the list of tokens to "
              "revoke; four of our tenants were read."),
        Story("SC-08", 3),
        Story("SC-05", 4, "contained",
              "Every build that installed the package is on the list. Runners stopped, tokens of "
              "the builds are being changed."),
        Story("SC-10", 5, "closed", "The key was 400 days old and nobody knew what used it.",
              "Key deleted, policy taken back, and the job moved to a role without keys."),
    ),
    "Northwind Traders": (
        Story("SC-04", 3, "contained",
              "Three servers cut off. The backups in the second account are untouched, so we can "
              "restore. Legal knows that data left."),
        Story("SC-06", 5, "investigating",
              "HR compares the papers of both applications. Nothing is said to the person yet."),
        Story("SC-03", 6, "closed", "Lena remembers the page: it asked to press Win and R.",
              "Laptop rebuilt, all sessions and the cloud key revoked, page blocked."),
        Story("SC-09", 7, "contained",
              "From the first sign-in to the upload in under an hour. Dana's sessions and keys are "
              "revoked, and the six servers that were reached are cut off."),
    ),
    "Contoso Health": (
        Story("SC-07", 3, "investigating",
              "No workstation is part of this. The host still calls out, and we are deciding when "
              "to cut it off."),
        Story("SC-02", 4, "contained",
              "The help desk did not call back before the reset. The new administrator account is "
              "off, and Owen has a security key."),
        Story("SC-11", 5, "investigating",
              "Nothing is encrypted, and all systems run. Legal and the data protection officer "
              "have the list of what was exported."),
        Story(LOOSE_ENDS, 2),
    ),
}  # fmt: skip
_AFTER = {"investigating": 1, "contained": 2, "closed": 3}  # steps taken


def _loose_ends(start: datetime, next_id: NextId) -> ScenarioResult:
    s = Scene(start, next_id, LOOSE_ENDS)
    carla = Person("carla.benn", "10.44.1.5", LEEDS, "192.0.2.144")
    temp = Person("project.admin", "10.44.1.6", LEEDS, "192.0.2.144")
    reader = Person("ines.falk", "10.44.1.7", LEEDS, "192.0.2.144")
    s.login(s.at(0, "10:20"), carla, app="Okta Admin Console")
    s.idp(
        s.at(0, "10:31"), carla, "user_lifecycle_create", temp,
        role="Super Administrator", device=carla.device,
    )  # fmt: skip
    s.file(
        s.at(0, "14:05"), reader, "C:\\Users\\ines.falk\\Desktop\\example-ransom_note.txt",
        image="C:\\Windows\\System32\\notepad.exe",
    )  # fmt: skip
    for n, (reference, name) in enumerate((("applicant-301", "Theo Lund"),
                                           ("applicant-302", "Marc Dahl"))):  # fmt: skip
        s.registered(
            s.at(0, "09:15") + timedelta(minutes=50 * n), reference, name,
            resume_fingerprint=f"{0x5E:032x}", device_fingerprint=f"{0x60 + n:032x}",
        )  # fmt: skip
    s.web(
        s.at(0, "11:02"), carla, "https://downloads.labsoft.example/viewer-9.iso",
        received=640 * 1_048_576, kind="application/octet-stream",
    )  # fmt: skip
    s.process(s.at(0, "11:15"), carla, "E:\\setup.exe", "setup.exe", integrity="High")
    kinds = ("docx", "xlsx", "pdf", "jpg", "pptx", "csv", "txt")
    for n in range(28):
        s.file(
            s.at(0, "16:20") + timedelta(seconds=9 * n), reader,
            f"D:\\Team\\ward-{n // 7 + 1}.{kinds[n % 7]}.sorted",
            action="file_rename", image="C:\\Tools\\tidy.exe",
        )  # fmt: skip
    for n in range(120):
        s.file(
            s.at(0, "16:40") + timedelta(seconds=3 * n), reader,
            f"D:\\Archive\\scan-{n + 1:03}.{kinds[n % 4]}.reviewed",
            action="file_rename", image="C:\\Tools\\tidy.exe",
        )  # fmt: skip
    s.process(
        s.at(0, "17:40"), carla, "C:\\Windows\\System32\\diskshadow.exe",
        "diskshadow /s C:\\Tools\\copy-before-update.dsh",
    )  # fmt: skip
    rules = ["DR-010", "DR-014", "DR-015", "DR-022", "DR-027", "DR-031"]
    return s.result([carla, reader], {"rules": rules, "incident": None})


def _script(name: str) -> ScenarioResult:
    if name != LOOSE_ENDS:
        return run_script(name)
    start = datetime(2026, 3, 2, tzinfo=UTC)
    counter = iter(range(10_000))
    return _loose_ends(start, lambda: f"{LOOSE_ENDS}-{next(counter)}")


def load_demo_stories(
    session: Session, now: datetime, stories: Sequence[Story]
) -> dict[str, Story]:
    """Store the stories in the session's organization. Returns whose story each event is. The
    caller runs detection, works the incidents with `work_stories`, and commits."""
    organization_id = organization_for_insert(session)
    owner: dict[str, Story] = {}
    for story in stories:
        script = _script(story.scenario)
        events = [*script.attack_events, *script.benign_events]
        first = min(e.ts for e in (script.attack_events or events))
        day = now.date() - timedelta(days=story.days_ago)
        shift = timedelta(days=(day - first.date()).days)
        if max(e.ts for e in events) + shift > now:
            raise ValueError(f"{story.scenario} does not end before now: start it earlier")
        ids = ids_for(organization_id, story.scenario)
        written = write_events(session, script, shift, ids)
        write_inventory(session, script, shift, ids, now)
        owner.update({e.id: story for e in written.events})
    return owner


def work_stories(
    session: Session, cases: CaseService, owner: dict[str, Story], now: datetime
) -> set[str]:
    """Take the worst incident of each story as far as its text says. Returns every incident that
    belongs to a story, so that nobody else works on it."""
    repository = IncidentRepository(session)
    found: dict[str, Story] = {}
    worst: dict[str, IncidentRecord] = {}
    for row in repository.search(limit=1000).items:  # most urgent first
        alerts = [a.alert for a in repository.alerts_of(row.incident.id)]
        story = next((owner[i] for a in alerts for i in a.event_ids if i in owner), None)
        if story is None:
            continue
        found[row.incident.id] = story
        worst.setdefault(story.scenario, row.incident)
    for incident in worst.values():
        seen = [i for a in repository.alerts_of(incident.id) for i in a.alert.event_ids[:2]]
        _work(cases, incident, found[incident.id], seen, now)
    return set(found)


def _work(
    cases: CaseService, incident: IncidentRecord, story: Story, seen: list[str], now: datetime
) -> None:
    steps = _AFTER.get(story.status, 0)
    if not steps:
        return
    # From its last event on: a later alert would open a case again that was closed too early.
    begin = max(incident.opened_at, incident.last_seen)

    def after(minutes: int) -> datetime:
        return min(begin + timedelta(minutes=minutes), now)

    todo: list[Callable[[], object]] = [
        lambda: cases.update(incident.id, after(9), status="contained"),
        lambda: cases.update(incident.id, after(260), status="closed", resolution=story.resolution),
    ]
    cases.update(incident.id, after(4), status="investigating")
    cases.keep_evidence(incident.id, seen[:12], None, after(5))
    cases.note(incident.id, story.note, after(8))
    for step in todo[: steps - 1]:
        step()
