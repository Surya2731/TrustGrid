"""What a verified request allows, and doing it. The one place that knows the response package."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal, cast

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.models import SimulatedTargetRecord
from trustgrid.response.accounts import AccountAction, act_on_account
from trustgrid.response.adapters import ActionError
from trustgrid.response.guardrails import Protection

# request type -> what it does to the account, and how that is said. The others are records only.
ACTIONS: dict[str, tuple[AccountAction, str]] = {
    "password_reset": ("reset_password", "Reset the password of {}"),
    "mfa_reset": ("reset_mfa", "Reset the MFA of {}"),
}


@dataclass(frozen=True)
class Outcome:
    status: Literal["done", "no_change", "unknown", "failed"]
    reason: str | None


def in_words(request_type: str, subject: str) -> str | None:
    """What the request allows once it is verified. None: nothing, it is only a record."""
    found = ACTIONS.get(request_type)
    return None if found is None else found[1].format(subject)


def why_protected(
    session: Session, settings: Settings, organization_id: str, login: str
) -> str | None:
    """Why this account must be left alone, as for a playbook. The account need not exist."""
    target = SimulatedTargetRecord(id="asked-for", kind="account", ref=login, state={})
    return Protection(session, settings, organization_id).reasons([target]).get(target.id)


def do(
    session: Session,
    organization_id: str,
    request_type: str,
    login: str,
    *,
    reference: str,
    now: datetime,
) -> Outcome:
    """Do it in the caller's transaction, on the simulated systems."""
    try:
        result = act_on_account(
            session, organization_id, ACTIONS[request_type][0], login, reference=reference, now=now
        )
    except ActionError as problem:
        return Outcome("failed", str(problem))
    return Outcome(
        cast(Literal["done", "no_change", "unknown", "failed"], result.status), result.reason
    )
