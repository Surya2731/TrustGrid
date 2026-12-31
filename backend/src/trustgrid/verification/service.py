"""Second-channel checks (RSP-08): start one, write down how it went, and do what was asked.

Somebody who took over a mailbox can ask for a password reset in it, and confirm it there too. So
a request counts as checked only when the person was reached another way than the request came in.
That the two really are different is up to whoever does the check: a call back to a number the
request itself gave, written down as "phone on file", cannot be told from a real one.

A check is good for a limited time and for one action. Every change takes the organization's lock
before it reads the state it judges. The caller commits.
"""

from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import record
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, InvalidRequestError, NotFoundError
from trustgrid.core.text import readable
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.models import VerificationRecord
from trustgrid.db.verification_repository import VerificationRepository
from trustgrid.verification.action import ACTIONS, do, why_protected
from trustgrid.verification.secrets import holds_a_secret

_NOT_READY = {
    "pending": "Nobody has confirmed this request through a second channel yet",
    "failed": "The check failed, so nothing may be done",
    "expired": "The check has run out. Start a new one",
    "used": "This was done already. Start a new check to do it again",
}


class ProtectedAccountError(ConflictError):
    """Refused, and written to the audit log: commit before letting it go on."""

    code = "protected_account"


def status_at(verification: VerificationRecord, now: datetime) -> str:
    """The same rule as the repository's, for one record."""
    runs_out = verification.status == "pending" or (
        verification.status == "verified" and verification.request_type in ACTIONS
    )
    return "expired" if runs_out and verification.expires_at <= now else verification.status


def _without_secrets(text: str, what: str) -> str:
    text = readable(text, what, lines=True)
    if holds_a_secret(text):
        raise InvalidRequestError(
            f"{what} looks like it holds a password, a one-time code or a key. Write how the "
            "person was checked, not what they told you. Nothing was saved"
        )
    return text


class VerificationService:
    """`audited` is off only while the demo is loaded, as for elevations."""

    def __init__(self, session: Session, *, audited: bool = True) -> None:
        self._session = session
        self._audited = audited
        self._verifications = VerificationRepository(session)

    def create(
        self,
        *,
        organization_id: str,
        request_type: str,
        subject: str,
        requested_via: str,
        note: str | None,
        email: str,
        minutes: int,
        now: datetime,
    ) -> VerificationRecord:
        subject = readable(subject, "The subject")
        note = _without_secrets(note, "The note") if note and note.strip() else None
        verification = VerificationRecord(
            id=str(uuid4()),
            organization_id=organization_id,
            request_type=request_type,
            subject=subject,
            requested_via=requested_via,
            note=note,
            status="pending",
            created_by=email,
            created_at=now,
            expires_at=now + timedelta(minutes=minutes),
            synthetic=self._verifications.is_about_generated_data(organization_id, subject),
        )
        self._verifications.add(verification)
        self._audit(
            "verification.created", verification, None, {"expires_at": verification.expires_at}
        )
        return verification

    def complete(
        self,
        verification_id: str,
        *,
        channel: str,
        passed: bool,
        evidence: str,
        email: str,
        now: datetime,
    ) -> VerificationRecord:
        evidence = _without_secrets(evidence, "The evidence")
        verification = self._held(verification_id)
        status = status_at(verification, now)
        if status == "expired":
            raise ConflictError(_NOT_READY["expired"])
        if status != "pending":
            raise ConflictError(f"The result of this check is on record already: {status}")
        if channel == verification.requested_via:
            raise InvalidRequestError(
                "The request came in through this channel. Whoever controls it could confirm "
                "their own request, so use another one"
            )
        verification.status = "verified" if passed else "failed"
        verification.channel, verification.evidence = channel, evidence
        verification.completed_by, verification.completed_at = email, now
        self._audit("verification.completed", verification, "pending", {"channel": channel})
        return verification

    def perform(
        self, verification_id: str, *, settings: Settings, now: datetime
    ) -> VerificationRecord:
        """Do what was asked, once. What does not work uses nothing up."""
        verification = self._held(verification_id)
        if verification.request_type not in ACTIONS:
            raise ConflictError(
                "This kind of request is only a record of the check: there is nothing to do here"
            )
        status = status_at(verification, now)
        if status != "verified":
            raise ConflictError(_NOT_READY[status])
        if settings.action_mode == "dry_run":
            raise ConflictError(
                "TRUSTGRID is in dry-run mode, in which nothing is changed. An administrator can "
                "change the mode (TRUSTGRID_ACTION_MODE). The check stays good until it runs out"
            )
        organization_id, subject = verification.organization_id, verification.subject
        if why := why_protected(self._session, settings, organization_id, subject):
            self._audit("verification.refused", verification, None, {"reason": "protected account"})
            raise ProtectedAccountError(
                f"{why}. A verified request does not change that: do this by hand"
            )
        outcome = do(
            self._session, organization_id, verification.request_type, subject,
            reference=verification.id, now=now,
        )  # fmt: skip
        if outcome.status not in ("done", "no_change"):
            raise ConflictError(
                f"Nothing was done: {outcome.reason or 'the action failed'}. The check can still "
                "be used"
            )
        verification.status, verification.used_at = "used", now
        self._audit("verification.used", verification, "verified", {"result": outcome.status})
        return verification

    # Inside -------------------------------------------------------------------------------------
    def _held(self, verification_id: str) -> VerificationRecord:
        organization_id = self._verifications.organization_of(verification_id)
        if organization_id is not None:
            IncidentRepository(self._session).hold(organization_id)
            if (verification := self._verifications.get(verification_id)) is not None:
                return verification
        raise NotFoundError("Verification not found")

    def _audit(
        self,
        action: str,
        verification: VerificationRecord,
        before: str | None,
        more: dict[str, Any],
    ) -> None:
        """Without the subject, the note and the evidence: those are about a person, and an audit
        entry outlives a purge of their data."""
        self._session.flush()
        if not self._audited:
            return
        record(
            self._session,
            action,
            target_type="verification",
            target_id=verification.id,
            before=None if before is None else {"status": before},
            after={
                "status": verification.status,
                "request_type": verification.request_type,
                "requested_via": verification.requested_via,
                **more,
            },
            organization_id=verification.organization_id,
        )
