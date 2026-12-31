"""Correlating the identities of an estate (IDN-09): reads people (not machines or AI agents) and
the analysts' decisions, and judges with identity.correlation. The result is worked out on each
request; only the decisions are stored."""

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.repositories import CorrelationDecisionRepository, IdentityRepository
from trustgrid.identity.correlation import Account, Correlation, Decision, correlate
from trustgrid.identity.orphans import KEY_ATTRIBUTES

_EXEMPT = ("machine", "ai_agent", "shadow")
_DEPARTMENT = ("department", "dept")


def emails_of(external_id: str, attributes: dict[str, object]) -> frozenset[str]:
    found = {external_id.strip().lower()} if "@" in external_id else set()
    for name, value in attributes.items():
        if (
            name.lower().replace("_", "") in KEY_ATTRIBUTES
            and isinstance(value, str)
            and "@" in value
        ):
            found.add(value.strip().lower())
    return frozenset(found)


def accounts_of(session: Session) -> list[Account]:
    found: list[Account] = []
    for row in IdentityRepository(session).orphan_rows():
        if row.identity_class in _EXEMPT:
            continue
        attributes = row.raw_attributes or {}
        department = next(
            (str(v) for k, v in attributes.items() if k.lower() in _DEPARTMENT and v), None
        )
        found.append(
            Account(
                identity_id=row.id,
                organization_id=row.organization_id,
                source=row.source,
                external_id=row.external_id,
                name=row.name,
                emails=emails_of(row.external_id, attributes),
                department=department,
                enabled=row.enabled,
            )
        )
    return found


def run_correlation(session: Session, settings: Settings) -> tuple[Correlation, list[Account]]:
    accounts = accounts_of(session)
    decisions = [
        Decision(a, b, "linked" if d == "linked" else "unlinked")
        for a, b, d in CorrelationDecisionRepository(session).all()
    ]
    result = correlate(
        accounts, decisions, candidate_threshold=settings.correlation_candidate_threshold
    )
    return result, accounts
