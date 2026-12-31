"""Asking for a privileged role, deciding on it, and ending it (IDN-14).

* Whoever asked never approves, by their user id. Neither does whoever would get the access.
* The time counts from the approval. The role is stored as an ordinary role grant with an end, so
  everything that judges roles sees access that is bound in time.
* A role the account holds already is never touched, so a request for it is refused, when it is
  made and again when it is approved. What is removed at the end is the grant this request made, and
  the same role if an import brought it in meanwhile: a list exported during the access has it too,
  without an end.
* A request nobody approved within a week has to be made again: the reason for it may be gone.

Every change takes the organization's lock before it reads the state it judges, so two people who
decide at the same moment are handled one after the other. The caller commits.
"""

from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import SYSTEM, AuditActor, record
from trustgrid.core.errors import AppError, ConflictError, NotFoundError
from trustgrid.core.text import readable
from trustgrid.db.elevation_repository import ElevationRepository
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.models import ElevationRecord
from trustgrid.db.repositories import IdentityRepository, RoleRepository
from trustgrid.elevation.beneficiary import own_accounts
from trustgrid.schemas.identity import Identity
from trustgrid.schemas.role import RoleGrant

ACCOUNT_GONE = "The account was deleted, and the role with it"
WAITS = timedelta(days=7)
TOO_OLD = f"Nobody decided on this within {WAITS.days} days. Ask again if it is still needed"


class OwnRequestError(AppError):
    status_code = 403
    code = "own_request"

    def __init__(self) -> None:
        super().__init__("You asked for this yourself, so somebody else has to approve it")


class OwnAccessError(AppError):
    status_code = 403
    code = "own_access"

    def __init__(self) -> None:
        super().__init__("This access is for your own account, so somebody else has to approve it")


def is_too_old(elevation: ElevationRecord, now: datetime) -> bool:
    """Whether it waited so long that it can no longer be approved."""
    return elevation.status == "pending" and elevation.requested_at + WAITS <= now


def is_own(elevation: ElevationRecord, user_id: str, email: str) -> bool:
    """Whether this user made the request. When the user who asked was deleted only the address is
    left: a new user with the same one is taken for the same person."""
    if elevation.requester_id is not None:
        return elevation.requester_id == user_id
    return elevation.requested_by.casefold() == email.casefold()


def _everywhere(scope: str) -> str:
    """Sources that do not say what a role applies to leave the scope empty."""
    return scope.casefold() or "*"


def _same(one: tuple[str, str], other: tuple[str, str]) -> bool:
    """Whether two (role, scope) are the same access, however they are written."""
    return one[0].casefold() == other[0].casefold() and _everywhere(one[1]) == _everywhere(other[1])


class ElevationService:
    """`audited` is off only while the demo is loaded: its story lies in the past, and an audit
    entry always says when it was written."""

    def __init__(self, session: Session, *, audited: bool = True) -> None:
        self._session = session
        self._audited = audited
        self._elevations = ElevationRepository(session)
        self._identities = IdentityRepository(session)
        self._roles = RoleRepository(session)

    def request(
        self,
        *,
        identity_id: str,
        role: str,
        scope: str,
        reason: str,
        minutes: int,
        user_id: str,
        email: str,
        now: datetime,
    ) -> ElevationRecord:
        role, scope = readable(role, "The role"), readable(scope, "The scope")
        reason = readable(reason, "The reason", lines=True)
        organization_id = self._identities.organization_of(identity_id)
        if organization_id is None:
            raise NotFoundError("Identity not found")
        self._hold(organization_id, now)
        identity = self._able(identity_id)
        self._refuse_if_held(identity_id, role, scope, now)
        for other in self._elevations.waiting_for(identity_id):
            if _same((other.role, other.scope), (role, scope)) and not is_too_old(other, now):
                raise ConflictError("A request for this role on this account is waiting already")
        elevation = ElevationRecord(
            id=str(uuid4()),
            organization_id=organization_id,
            identity_id=identity_id,
            identity_name=identity.name,
            role=role,
            scope=scope,
            reason=reason,
            duration_minutes=minutes,
            status="pending",
            requester_id=user_id,
            requested_by=email,
            requested_at=now,
            synthetic=identity.synthetic,
        )
        self._elevations.add(elevation)
        self._audit("elevation.requested", elevation, None, {"reason": reason})
        return elevation

    def approve(
        self, elevation_id: str, *, user_id: str, email: str, now: datetime
    ) -> ElevationRecord:
        elevation = self._held(elevation_id, now)
        if is_own(elevation, user_id, email):
            raise OwnRequestError
        self._must_wait(elevation)
        if elevation.identity_id is None:
            raise ConflictError("The account no longer exists. Reject this request")
        if own_accounts(self._session, [elevation.identity_id], email):
            raise OwnAccessError
        if is_too_old(elevation, now):
            raise ConflictError(TOO_OLD)
        identity = self._able(elevation.identity_id)
        self._refuse_if_held(identity.id, elevation.role, elevation.scope, now)
        ends = now + timedelta(minutes=elevation.duration_minutes)
        grant = RoleGrant(
            identity_id=identity.id,
            role=elevation.role,
            scope=elevation.scope,
            granted_at=now,
            expires_at=ends,
            synthetic=identity.synthetic,
        )
        self._roles.add_many([grant])
        elevation.status, elevation.grant_id = "active", grant.id
        elevation.decided_by, elevation.decided_at = email, now
        elevation.expires_at = ends
        self._audit("elevation.approved", elevation, "pending", {"role_granted": True})
        return elevation

    def reject(
        self, elevation_id: str, *, reason: str, email: str, now: datetime
    ) -> ElevationRecord:
        """Also how somebody takes back their own request: saying no gives nobody anything."""
        reason = readable(reason, "The reason", lines=True)
        elevation = self._held(elevation_id, now)
        self._must_wait(elevation)
        elevation.status, elevation.decision_reason = "rejected", reason
        elevation.decided_by, elevation.decided_at = email, now
        self._audit("elevation.rejected", elevation, "pending", {"reason": reason})
        return elevation

    def revoke(self, elevation_id: str, *, reason: str, now: datetime) -> ElevationRecord:
        """`decided_by` stays who approved it; the audit log says who ended it."""
        reason = readable(reason, "The reason", lines=True)
        elevation = self._held(elevation_id, now)
        if elevation.status != "active":
            raise ConflictError(f"This access is not active: it is {elevation.status}")
        removed = self._end(elevation, "revoked", now)
        elevation.decision_reason = reason
        self._audit("elevation.revoked", elevation, "active", {"reason": reason, **removed})
        return elevation

    def end_what_is_over(self, organization_id: str, now: datetime) -> int:
        """Take away what has run out, and close what lost its account. By nobody in particular,
        even when it happens during somebody's request. The organization must be held."""
        ended = self._elevations.ended(organization_id, now)
        for elevation in ended:
            if elevation.expires_at is not None and elevation.expires_at <= now:
                removed = self._end(elevation, "expired", now)
                self._audit("elevation.expired", elevation, "active", removed, SYSTEM)
            else:
                removed = self._end(elevation, "revoked", now)
                elevation.decision_reason = ACCOUNT_GONE
                more = {"reason": ACCOUNT_GONE, **removed}
                self._audit("elevation.revoked", elevation, "active", more, SYSTEM)
        self._session.flush()
        return len(ended)

    # Inside -------------------------------------------------------------------------------------
    def _hold(self, organization_id: str, now: datetime) -> None:
        IncidentRepository(self._session).hold(organization_id)
        # The expirer may not have run yet: what is over must not stand in the way.
        self.end_what_is_over(organization_id, now)

    def _held(self, elevation_id: str, now: datetime) -> ElevationRecord:
        organization_id = self._elevations.organization_of(elevation_id)
        if organization_id is not None:
            self._hold(organization_id, now)
            if (elevation := self._elevations.get(elevation_id)) is not None:
                return elevation
        raise NotFoundError("Request not found")

    @staticmethod
    def _must_wait(elevation: ElevationRecord) -> None:
        if elevation.status != "pending":
            raise ConflictError(f"This request was decided already: it is {elevation.status}")

    def _able(self, identity_id: str) -> Identity:
        identity = self._identities.get(identity_id)
        if identity is None:
            raise NotFoundError("Identity not found")
        if not identity.enabled:
            raise ConflictError("The account is disabled, so it cannot be given a role")
        return identity

    def _refuse_if_held(self, identity_id: str, role: str, scope: str, now: datetime) -> None:
        for grant in self._roles.for_identity(identity_id):
            if grant.expires_at is not None and grant.expires_at <= now:
                if (grant.role, grant.scope) == (role, scope):
                    raise ConflictError(
                        "A grant of this role that has run out is still on record for this "
                        "account. Remove it at its source, or ask for another scope"
                    )
            elif _same((grant.role, grant.scope), (role, scope)):
                raise ConflictError("The account holds this role already")

    def _end(self, elevation: ElevationRecord, status: str, now: datetime) -> dict[str, Any]:
        """Take the role away. Returns what was removed, for the audit log."""
        elevation.status, elevation.ended_at = status, now
        repository = self._elevations
        removed = elevation.grant_id is not None and repository.remove_grant(elevation.grant_id)
        copies = 0
        if elevation.identity_id is not None and elevation.decided_at is not None:
            # The account did not hold this role when it was approved, so the same one that is
            # newer than that came in with an import.
            for grant in repository.grants_since(elevation.identity_id, elevation.decided_at):
                if _same((grant.role, grant.scope), (elevation.role, elevation.scope)):
                    copies += repository.remove_grant(grant.id)
        return {"role_removed": removed, "imported_copies_removed": copies}

    def _audit(
        self,
        action: str,
        elevation: ElevationRecord,
        before: str | None,
        more: dict[str, Any],
        actor: AuditActor | None = None,
    ) -> None:
        """The account by its id only: a name would outlive a purge of its data."""
        self._session.flush()
        if not self._audited:
            return
        record(
            self._session,
            action,
            target_type="elevation",
            target_id=elevation.id,
            before=None if before is None else {"status": before},
            after={
                "status": elevation.status,
                "identity_id": elevation.identity_id,
                "role": elevation.role,
                "scope": elevation.scope,
                "duration_minutes": elevation.duration_minutes,
                "expires_at": elevation.expires_at,
                **more,
            },
            organization_id=elevation.organization_id,
            actor=actor,
        )
