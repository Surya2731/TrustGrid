"""Finding reused credentials across an estate (IDN-15): reads fingerprinted credentials and
judges them with identity.reuse. An estate with no fingerprints is not judged (no data is not a
finding), and says so."""

from datetime import datetime

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.repositories import CredentialRepository, IdentityRepository
from trustgrid.identity.privilege import AccountView, privileged_bases
from trustgrid.identity.reuse import Held, ReuseGroup, find_reuse


def scan_reuse(session: Session, settings: Settings, now: datetime) -> tuple[list[ReuseGroup], int]:
    """The reused credentials, and how many credentials carry a fingerprint at all."""
    rows = CredentialRepository(session).with_fingerprint()
    if not rows:
        return [], 0
    ids = {r.identity_id for r in rows}
    attributes = IdentityRepository(session).attributes_for(ids)
    first = {r.identity_id: r for r in rows}
    accounts = {
        i: AccountView(r.source, r.external_id, r.name, attributes.get(i, {}))
        for i, r in first.items()
    }
    bases = privileged_bases(session, settings, accounts, now)
    held = [
        Held(
            organization_id=r.organization_id,
            identity_id=r.identity_id,
            name=r.name,
            external_id=r.external_id,
            source=r.source,
            credential_id=r.credential_id,
            type=r.type,
            fingerprint=r.fingerprint,
            environment=r.environment,
            privileged=bases.get(r.identity_id) is not None,
            active=r.active,
        )
        for r in rows
    ]
    return find_reuse(held), len(rows)
