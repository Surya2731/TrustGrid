"""Demo alerts and incidents, raised by the real detection on the demo events (TEL-04, RSP-06).

Nothing here writes an alert or an incident itself. A few more events are stored, the rules run
over everything the estate has, and the incidents that come out are then worked the way an analyst
would, at the times it would have happened:

* today: one attacker address behind a service account, an AWS user and a stolen session, which
  correlation joins into one incident on three surfaces; and one incident in every status;
* the four weeks before: a few closed incidents a week, found and contained a little faster each
  time, so the MTTD and MTTR trend has a shape;
* where they are asked for, whole attack stories of the last days (demo_stories.py).

Users do not exist yet when this runs, so nobody is assigned: call `assign_demo_incidents` once
they do.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cache
from uuid import NAMESPACE_URL, uuid5

from pydantic import SecretStr
from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.datagen.demo_stories import Story, load_demo_stories, work_stories
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.models import IncidentRecord
from trustgrid.db.repositories import EventRepository, IdentityRepository
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.detect.store import RuleStore
from trustgrid.incidents.auto import builtin_rules
from trustgrid.incidents.cases import CaseService
from trustgrid.incidents.detection import Detection, rules_in_force, scoped
from trustgrid.schemas.event import Actor, ActorType, Event, Geo, Outcome, SourceType, Surface

ANALYST = "analyst@demo.test"  # both are logins datagen/demo.py makes
ADMIN = "admin@demo.test"
ATTACKER = "203.0.113.66"  # documentation range, never a real address
_ARN = "arn:aws:iam::123456789012:user/"
_PERSONAS = frozenset(  # they have today's story
    f"{name}@example.test" for name in ("viktor.hale", "maya.patel", "liam.brooks", "noah.kim")
)
_NOTICED = timedelta(minutes=2)  # from a rule's condition being met to TRUSTGRID raising it
_HISTORY = timedelta(days=40)


@dataclass(frozen=True)
class _Past:
    """One incident of an earlier week."""

    week: int  # weeks ago
    day: float  # days before that
    kind: str
    minutes: int  # from the first event to the one that fires the rule
    contain: int | None  # minutes from the first alert; None: a false positive, closed early
    note: str
    resolution: str


_PAST = (
    _Past(4, 0.6, "travel", 52, 410, "Called the user: they are at home. Sessions revoked.",
          "Stolen password, bought in a leak. Password and sessions reset, MFA enforced."),
    _Past(4, 1.7, "session", 95, 360, "The second address is a hosting provider.",
          "Session cookie stolen by a browser extension. Extension blocked, sessions revoked."),
    _Past(4, 2.8, "travel", 47, None, "The user is on a business trip and booked it themselves.",
          "False positive: a planned trip, confirmed by phone."),
    _Past(4, 3.4, "fatigue", 13, 295, "The user approved the fifth prompt to make it stop.",
          "Password reset, number matching switched on for the whole team."),
    _Past(3, 0.5, "session", 62, 300, "Same session on two continents, nobody travelled.",
          "Session revoked and the laptop rebuilt."),
    _Past(3, 1.6, "travel", 41, 265, "The first sign-in is the real one.",
          "Account taken over through a reused password. Reset, and reuse checked."),
    _Past(3, 2.9, "fatigue", 9, 215, "Prompts started right after a password reset by phone.",
          "The help desk was tricked into the reset. Call-back rule introduced."),
    _Past(2, 0.7, "session", 48, 330, "Took long: the person on call could not reach the owner.",
          "Session revoked. Escalation contacts added for this system."),
    _Past(2, 1.5, "policy", 0, None, "There is a change ticket for this.",
          "False positive: planned change CHG-1042."),
    _Past(2, 2.4, "travel", 35, 205, "Sign-in from a country we have no staff in.",
          "Password and sessions reset. Country blocked by policy."),
    _Past(2, 3.3, "fatigue", 9, 180, "Four prompts, then approved.",
          "Password reset, security key issued."),
    _Past(1, 0.5, "chain", 6, 140, "After getting in they went straight to the audit trail.",
          "Taken over by MFA fatigue; logging was off for 12 minutes and nothing was changed. "
          "Keys rotated, trail protected by policy."),
    _Past(1, 1.4, "session", 22, 120, "Matches the pattern of two weeks ago.",
          "Session revoked within two hours, device cleaned."),
    _Past(1, 2.3, "travel", 18, 95, "Blocked the country before calling the user.",
          "Stolen password. Reset before any data was opened."),
)  # fmt: skip
_TYPOS = (  # a medium alert opens no incident by itself; these were judged on the alert list
    (3, 2.1, "dismissed", "An old phone kept trying the previous password"),
    (2, 1.1, "acknowledged", "Locked out by policy. The user has a new password"),
)


@cache
def _rules() -> RuleStore:
    """Read from their files once, not once for every organization."""
    return RuleStore(builtin_rules())


class _Script:
    """Events with ids that depend only on the organization, the moment and their order."""

    def __init__(self, organization_id: str, now: datetime) -> None:
        self._seed = f"demo-incidents:{organization_id}:{now.isoformat()}"
        self.events: list[Event] = []

    def add(
        self,
        when: datetime,
        login: str,
        action: str,
        ip: str,
        *,
        actor_id: str | None = None,
        source: SourceType = SourceType.IDP,
        source_id: str = "demo-okta-attacks",
        surface: Surface = Surface.IDENTITY,
        kind: ActorType = ActorType.HUMAN,
        outcome: Outcome = Outcome.SUCCESS,
        session: str | None = None,
        device: str | None = None,
        country: str | None = None,
    ) -> None:
        self.events.append(
            Event(
                id=str(uuid5(NAMESPACE_URL, f"{self._seed}:{len(self.events)}")),
                ts=when,
                source_type=source,
                source_id=source_id,
                surface=surface,
                actor=Actor(id=actor_id or login, type=kind, name=login),
                action=action,
                outcome=outcome,
                src_ip=ip,
                session_id=session,
                device_id=device,
                geo=Geo(country=country) if country else None,
                synthetic=True,
            )
        )

    def cloud(self, when: datetime, login: str, action: str, ip: str) -> None:
        self.add(
            when,
            login,
            action,
            ip,
            actor_id=f"{_ARN}{login}",
            source=SourceType.CLOUD_AUDIT,
            source_id="demo-aws-attacks",
            surface=Surface.CLOUD,
        )


def _today(script: _Script, now: datetime) -> None:
    """More of three attacks the demo logs already hold, from one address that ties them: the
    backup account signs in, the audit trail goes off, and a stolen session opens files."""
    start = now - timedelta(hours=7)
    script.add(
        start - timedelta(minutes=12),
        "svc-backup@example.test",
        "login",
        ATTACKER,
        actor_id="00usvcbackup0000001",
        kind=ActorType.MACHINE,
    )
    script.cloud(start + timedelta(minutes=1), "dev.rao", "stop_logging", ATTACKER)
    script.cloud(start + timedelta(minutes=6), "dev.rao", "put_user_policy", ATTACKER)
    # One of the sign-ins to many devices also shows in a SaaS log: a second surface, which raises
    # that incident from high to critical.
    script.add(
        now - timedelta(hours=9, minutes=36),
        "liam.brooks@example.test",
        "login",
        "198.51.100.88",
        actor_id="00uliam000000000003",
        source=SourceType.SAAS_AUDIT,
        source_id="saas_audit-01",
        surface=Surface.SAAS,
        device="lab-host-3",
    )
    for n in range(4):
        script.add(
            now - timedelta(hours=6) + timedelta(minutes=2 * n + 2),
            "liam.brooks@example.test",
            "file_download",
            ATTACKER,
            actor_id="00uliam000000000003",
            source=SourceType.SAAS_AUDIT,
            source_id="saas_audit-01",
            surface=Surface.SAAS,
            session="sess-hijack-1",
        )


def _before(script: _Script, start: datetime, past: _Past, who: str, n: int) -> None:
    """The events of an earlier incident: just enough of them for its rule."""
    home, away = f"203.0.113.{150 + n}", f"198.51.100.{170 + n}"
    end = start + timedelta(minutes=past.minutes)
    if past.kind == "travel":
        script.add(start, who, "login", home, country="US")
        script.add(end, who, "login", away, country=("RO", "BR", "VN", "NG")[n % 4])
    elif past.kind == "session":
        session = f"sess-demo-{n}"
        script.add(start, who, "login", home, session=session, country="US")
        # The cookie is used from abroad: no new sign-in, so no journey for DR-001 to see.
        script.add(end, who, "user_authentication_sso", away, session=session, country="NL")
    elif past.kind == "policy":
        script.cloud(start, who, "attach_role_policy", home)
    else:  # MFA fatigue; in a chain it goes on in the cloud
        step = timedelta(minutes=past.minutes) / 5
        for i in range(5):
            script.add(
                start + step * i,
                who,
                "user_mfa_okta_verify_deny_push",
                away,
                outcome=Outcome.FAILURE,
            )
        script.add(end, who, "login", away)
        if past.kind == "chain":
            script.cloud(end + timedelta(minutes=9), who, "stop_logging", away)


def _people(session: Session) -> list[str]:
    """Logins of ordinary people of this estate, in a fixed order."""
    found = sorted(
        {
            row.external_id
            for row in IdentityRepository(session).orphan_rows()
            if row.identity_class == "human"
            and row.enabled
            and "@" in row.external_id
            and row.external_id[0].isalpha()
            and row.external_id not in _PERSONAS
        }
    )
    return found or ["alex.example@example.test"]


def load_demo_incidents(session: Session, now: datetime, stories: Sequence[Story] = ()) -> None:
    """For the session's organization, after its events are stored. `stories` are the scenarios
    that also happened there (see demo_stories.STORIES). The caller commits."""
    organization_id = organization_for_insert(session)
    with scoped(session, organization_id):
        _load(session, organization_id, now, stories)


def _load(session: Session, organization_id: str, now: datetime, stories: Sequence[Story]) -> None:
    script = _Script(organization_id, now)
    _today(script, now)
    people = _people(session)
    planned: dict[datetime, _Past] = {}
    for n, past in enumerate(_PAST):
        start = now - timedelta(days=7 * past.week + past.day)
        planned[start] = past
        _before(script, start, past, people[n * 7 % len(people)], n)
    typed: dict[datetime, tuple[str, str]] = {}
    for n, (week, day, status, reason) in enumerate(_TYPOS):
        start = now - timedelta(days=7 * week + day)
        typed[start] = (status, reason)
        for i in range(11):
            script.add(
                start + timedelta(seconds=20 * i),
                people[-1 - n % len(people)],
                "login",
                f"203.0.113.{190 + n}",
                outcome=Outcome.FAILURE,
            )
    EventRepository(session).insert_new(script.events)
    told = load_demo_stories(session, now, stories)

    settings = Settings.model_construct(jwt_secret=SecretStr(""))  # the defaults, whatever is set
    Detection(session, settings, organization_id, now, seen_at=lambda t: t + _NOTICED).run(
        rules_in_force(session, _rules()), now - _HISTORY
    )
    repository = IncidentRepository(session)
    cases = CaseService(session, ANALYST, alone=True)
    in_a_story = work_stories(session, cases, told, now)
    for alert in (row.alert for row in repository.search_alerts(limit=1000).items):
        if alert.incident_id in in_a_story:
            continue
        if alert.first_seen in typed and alert.rule_id == "DR-007":
            status, reason = typed[alert.first_seen]
            cases.triage(alert.id, status, reason, alert.detected_at + timedelta(minutes=12))
        elif alert.rule_id == "DR-007":
            reason = "Locked out by policy after the tenth try. Asked the user to call back"
            cases.triage(alert.id, "acknowledged", reason, alert.detected_at + timedelta(minutes=9))
    for row in repository.search(limit=1000).items:
        if row.incident.id in in_a_story:
            continue
        if (found := planned.get(row.incident.first_seen)) is not None:
            _close(cases, row.incident, found)
        else:
            _work(session, cases, row.incident)


def _close(cases: CaseService, incident: IncidentRecord, past: _Past) -> None:
    """Work an earlier incident to its end."""
    opened, first_alert = incident.opened_at, incident.detected_at
    cases.update(incident.id, opened + timedelta(minutes=14), status="investigating")
    noted = opened + timedelta(minutes=35)
    cases.note(incident.id, past.note, noted)
    if past.contain is None:
        cases.update(
            incident.id,
            noted + timedelta(minutes=10),
            status="closed",
            resolution=past.resolution,
        )
        return
    contained = first_alert + timedelta(minutes=past.contain)
    cases.update(incident.id, contained, status="contained")
    closed = contained + timedelta(hours=5)
    cases.update(incident.id, closed, status="closed", resolution=past.resolution)


def _work(session: Session, cases: CaseService, incident: IncidentRecord) -> None:
    """Take today's incidents as far as an analyst would have by now. The rest stay open."""
    alerts = [row.alert for row in IncidentRepository(session).alerts_of(incident.id)]
    rules = {a.rule_id for a in alerts}
    opened = incident.opened_at
    seen = [event_id for a in alerts for event_id in a.event_ids[:3]]

    def after(minutes: int) -> datetime:
        return opened + timedelta(minutes=minutes)

    if "DR-016" in rules:
        _attack(cases, incident.id, seen, after)
    elif "DR-001" in rules:
        _travel(cases, incident.id, seen, after)
    elif "DR-028" in rules:
        _devices(cases, incident.id, seen, after)
    elif rules == {"DR-011"}:
        _farm(cases, incident.id, after)


def _attack(
    cases: CaseService, incident_id: str, seen: list[str], after: Callable[[int], datetime]
) -> None:
    cases.update(incident_id, after(11), status="investigating")
    cases.note(
        incident_id,
        f"One address, {ATTACKER}, is behind the service account, the AWS user and the stolen "
        "session. The audit trail was switched off first, so treat the gap as unseen.",
        after(26),
    )
    cases.keep_evidence(incident_id, seen, "The address that ties the three together", after(29))
    cases.note(incident_id, "Asked the cloud team to switch the trail back on.", after(41))


def _travel(
    cases: CaseService, incident_id: str, seen: list[str], after: Callable[[int], datetime]
) -> None:
    cases.update(incident_id, after(16), status="investigating")
    cases.keep_evidence(incident_id, seen, "The two sign-ins, thirty minutes apart", after(24))
    cases.note(
        incident_id,
        "Reached Viktor by phone: in Austin all day. The second sign-in is not theirs.",
        after(38),
    )
    cases.update(incident_id, after(74), status="contained")
    cases.note(
        incident_id,
        "Sessions revoked and password reset. Before closing: what was opened in the console?",
        after(80),
    )


def _devices(
    cases: CaseService, incident_id: str, seen: list[str], after: Callable[[int], datetime]
) -> None:
    cases.update(incident_id, after(19), status="investigating")
    cases.note(incident_id, "Could be lab machines being set up. Asked the owner.", after(33))
    cases.keep_evidence(incident_id, seen, None, after(34))


def _farm(cases: CaseService, incident_id: str, after: Callable[[int], datetime]) -> None:
    cases.update(incident_id, after(585), status="investigating")
    cases.update(
        incident_id,
        after(597),
        status="closed",
        resolution="False positive: the nightly build signs in from every runner. "
        "Asked the owner to move it to tokens.",
    )


def assign_demo_incidents(session: Session) -> None:
    """Give the demo's incidents to people, once the demo's users exist: an organization's own
    administrator where it has one, otherwise the platform's analyst and administrator in turn.
    What is still open and not urgent stays with nobody. The caller commits."""
    for organization_id in IncidentRepository(session).active_organizations():
        with scoped(session, organization_id):
            repository = IncidentRepository(session)
            cases = CaseService(session, ADMIN, alone=True)
            people = {email: user_id for user_id, email in cases.assignees(organization_id)}
            staff = [people[email] for email in (ANALYST, ADMIN) if email in people]
            own = [i for email, i in people.items() if email not in (ANALYST, ADMIN)]
            team = own or staff
            if not team:
                continue
            for n, row in enumerate(repository.search(limit=1000, newest_first=True).items):
                incident = row.incident
                if not incident.synthetic or incident.assignee_id is not None:
                    continue
                if incident.status == "open" and incident.priority < 60:
                    continue
                cases.update(
                    incident.id,
                    incident.opened_at + timedelta(minutes=6),
                    assignee_id=team[n % len(team)],
                )
