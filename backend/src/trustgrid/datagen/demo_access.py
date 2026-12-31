"""Demo requests for temporary access and second-channel checks, in every state (IDN-14, RSP-08).

They are made with the real services, at the times it would have happened, for accounts the demo
has. Two things run on after the demo is loaded: the active access and the open checks end about a
day later, as they would in real life.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from trustgrid.datagen.demo_incidents import ADMIN, ANALYST
from trustgrid.db.auth_repository import UserRepository
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.repositories import IdentityRepository
from trustgrid.elevation.service import ElevationService
from trustgrid.incidents.detection import scoped
from trustgrid.schemas.user import Role, UserAccount
from trustgrid.verification.service import VerificationService

_DAY = 1440  # minutes, and the longest time either of them can have


@dataclass(frozen=True)
class _Access:
    ago: int  # minutes since it was asked for
    role: str
    scope: str
    reason: str
    minutes: int
    end: str  # its state now
    why: str = ""
    after: int = 9  # minutes until it was decided
    by_boss: bool = False  # the administrator asked, so somebody else has to approve


_ACCESS = (  # oldest first
    _Access(9 * _DAY, "SharePoint Administrator", "sites/finance",
            "Move the finance site to its new owner before the audit", 120, "expired"),
    _Access(5 * _DAY, "User Administrator", "*",
            "Create the accounts for the new support team", 240, "revoked",
            "Finished early: all twelve accounts exist"),
    _Access(3 * _DAY, "Global Administrator", "*",
            "Need full access for the migration this week", _DAY, "rejected",
            "Ask for the role the task needs. Exchange Administrator is enough for this", 41),
    _Access(2 * _DAY + 200, "Privileged Role Administrator", "*",
            "Clean up role assignments of people who left", 60, "expired", after=16),
    _Access(75, "Exchange Administrator", "*",
            "Migrate the shared mailboxes, change CHG-1057", _DAY, "active", after=12),
    _Access(38, "Security Administrator", "*",
            "Tune the sign-in policy after yesterday's incident", 120, "pending", by_boss=True),
    _Access(14, "Intune Administrator", "devices/laptops",
            "Push the disk encryption policy to the sales laptops", 90, "pending"),
)  # fmt: skip


@dataclass(frozen=True)
class _Check:
    ago: int
    kind: str
    subject: str | None  # None: one of the demo's accounts
    via: str
    note: str | None
    minutes: int
    end: str
    channel: str = ""
    evidence: str = ""


_CHECKS = (  # oldest first
    _Check(6 * _DAY, "payment_change", "Fabrikam Supplies", "email",
           "Mail asks to pay the next invoice into a new bank account", 60, "failed",
           "phone_on_file", "Called the number in our contract: they know nothing about a change"),
    _Check(4 * _DAY, "remote_hire", "Backend contractor, starts in January", "video_call",
           "Agency sent the documents, first interview was by video", 60, "verified",
           "in_person", "Came to the office. Face and passport match the documents"),
    _Check(2 * _DAY, "password_reset", None, "phone_on_file",
           "Caller could not name their manager and was in a hurry", 60, "expired"),
    _Check(_DAY + 90, "password_reset", None, "email",
           "Back from leave and locked out", 60, "used",
           "manager", "Their manager confirmed on the team call that it was them"),
    _Check(44, "mfa_reset", None, "chat",
           "New phone, the old authenticator is gone", _DAY, "verified",
           "video_call", "On camera with the staff badge, same face as on file"),
    _Check(21, "password_reset", None, "chat",
           "Says the laptop asks for a password every hour", _DAY, "pending"),
    _Check(8, "access_request", None, "email",
           "Asks for the finance share, says the manager agreed", _DAY, "pending"),
)  # fmt: skip


def load_demo_access(session: Session, now: datetime) -> None:
    """For every organization, once the demo's accounts and logins exist. The caller commits."""
    users = UserRepository(session)
    analyst, admin = users.get_by_email(ANALYST), users.get_by_email(ADMIN)
    if analyst is None or admin is None:
        return
    for organization_id in IncidentRepository(session).active_organizations():
        with scoped(session, organization_id):
            own = [
                user
                for email in sorted(IncidentRepository(session).people_of(organization_id))
                if (user := users.get_by_email(email)) is not None and user.role is Role.ENTERPRISE
            ]
            people = _people(session)
            if len(people) < len(_ACCESS):
                continue
            boss = own[0] if own else admin
            _access(session, organization_id, people, analyst, boss, now)
            _checks(session, organization_id, people, analyst, boss, now)


def _people(session: Session) -> list[tuple[str, str]]:
    """(id, login) of generated people who may be given a role, in a fixed order."""
    logins = {
        row.id: row.external_id
        for row in IdentityRepository(session).orphan_rows()
        if row.identity_class == "human" and row.enabled and "@" in row.external_id
    }
    found = sorted((login, identity_id) for identity_id, login in logins.items())
    # Spread out, so that they are not all people whose names start with the same letter.
    step = max(1, len(found) // 12)
    return [(identity_id, login) for login, identity_id in found[::step]]


def _access(
    session: Session,
    organization_id: str,
    people: list[tuple[str, str]],
    analyst: UserAccount,
    boss: UserAccount,
    now: datetime,
) -> None:
    service = ElevationService(session, audited=False)
    for (identity_id, _login), story in zip(people, _ACCESS, strict=False):
        asked = now - timedelta(minutes=story.ago)
        decided = asked + timedelta(minutes=story.after)
        who = boss if story.by_boss else analyst
        made = service.request(
            identity_id=identity_id, role=story.role, scope=story.scope, reason=story.reason,
            minutes=story.minutes, user_id=who.id, email=who.email, now=asked,
        )  # fmt: skip
        made.synthetic = True
        if story.end == "pending":
            continue
        if story.end == "rejected":
            service.reject(made.id, reason=story.why, email=boss.email, now=decided)
            continue
        service.approve(made.id, user_id=boss.id, email=boss.email, now=decided)
        if story.end == "revoked":
            service.revoke(made.id, reason=story.why, now=decided + timedelta(minutes=35))
        elif story.end == "expired":
            ends = decided + timedelta(minutes=story.minutes, seconds=11)
            service.end_what_is_over(organization_id, ends)


def _checks(
    session: Session,
    organization_id: str,
    people: list[tuple[str, str]],
    analyst: UserAccount,
    boss: UserAccount,
    now: datetime,
) -> None:
    service = VerificationService(session, audited=False)
    for n, story in enumerate(_CHECKS):
        started = now - timedelta(minutes=story.ago)
        checked = started + timedelta(minutes=17)
        who, other = (boss, analyst) if n % 3 == 2 else (analyst, boss)
        made = service.create(
            organization_id=organization_id, request_type=story.kind,
            subject=story.subject or people[-1 - n % len(people)][1], requested_via=story.via,
            note=story.note, email=who.email, minutes=story.minutes, now=started,
        )  # fmt: skip
        made.synthetic = True
        if not story.channel:
            continue
        service.complete(
            made.id, channel=story.channel, passed=story.end != "failed",
            evidence=story.evidence, email=other.email, now=checked,
        )  # fmt: skip
        if story.end == "used":
            # Nothing is reset here: they have chosen a new password since, so the simulated
            # account is as it should be.
            made.status, made.used_at = "used", checked + timedelta(minutes=2)
    session.flush()
