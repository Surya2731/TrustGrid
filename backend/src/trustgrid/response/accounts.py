"""Password and MFA resets for requests that were verified through a second channel (RSP-08).

Outside any playbook: a person asked, another person checked, and one account is changed. The same
adapters do it, and the change is recorded in the caller's transaction. Protected accounts are not
refused here: protection is against playbooks, and this is one person's decision about one account.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import record
from trustgrid.db.incident_repository import IncidentRepository
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.response.adapters import changed_fields, load_adapters
from trustgrid.response.marks import signed
from trustgrid.response.plan import target_of
from trustgrid.response.units import scoped

AccountAction = Literal["reset_password", "reset_mfa"]


@dataclass(frozen=True)
class AccountResult:
    status: Literal["done", "no_change", "unknown"]
    reason: str | None = None  # why nothing changed
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None


def act_on_account(
    session: Session,
    organization_id: str,
    action: AccountAction,
    login: str,
    *,
    reference: str,
    now: datetime | None = None,
) -> AccountResult:
    """Reset the password or MFA of the account with exactly this login, in any letter case.
    `reference` says what allowed it, such as the verification's id. The caller commits."""
    if action not in ("reset_password", "reset_mfa"):
        raise ValueError(f"{action} is not for verified requests")
    adapter = load_adapters()[action]
    at = now or datetime.now(UTC)
    repository = ResponseRepository(session)
    with scoped(session, organization_id):
        IncidentRepository(session).hold(organization_id)
        found = repository.targets_named(organization_id, "account", [login.strip()])
        if len(found) != 1:
            why = "No such account in the simulated systems"
            return AccountResult("unknown", why if not found else "Several accounts have this name")
        target, raw = target_of(found[0]), found[0].state
        after = adapter.apply(target, at)
        fields = changed_fields(target.state, after)
        if not fields:
            return AccountResult("no_change", adapter.unchanged(target), target.state, after)
        repository.save_target(
            found[0], signed(after, raw, fields, f"verified:{reference}"), None, at
        )
        record(
            session,
            "account.verified_reset",
            target_type="simulated_account",
            target_id=found[0].id,
            before=target.state,
            after={**after, "action": action, "because_of": reference},
            organization_id=organization_id,
        )
        return AccountResult("done", None, target.state, after)
