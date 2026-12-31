"""Managing application users (FND-12): create, change role or state, and the rules around it.

The rules that matter: enterprise and customer accounts belong to one existing organization and
staff to none; an enterprise administrator manages only the enterprise and customer accounts of
their own organization (anyone else does not exist for them) and cannot change their own; the
last active administrator can never be demoted or disabled; disabling a user ends all their
sessions at once. Role changes need no extra step: every request reads the user's role from the
database, so a change applies to tokens already issued.
"""

import secrets
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from trustgrid.audit.recorder import record
from trustgrid.auth.passwords import hash_password, validate_password_strength
from trustgrid.auth.sso_errors import NoSsoLinkError, UsesSingleSignOnError
from trustgrid.auth.users import (
    ONLY_THESE_BELONG,
    ROLE_NAMES,
    create_user,
    may_use_password,
    normalize_email,
)
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, InvalidRequestError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.db.auth_repository import AuthSessionRepository, UserMfaRepository, UserRepository
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.db.sso_repository import SsoAccountRepository
from trustgrid.schemas.user import ORGANIZATION_ROLES, Role, UserAccount

log = get_logger("trustgrid.users")


def organization_limit(actor: UserAccount) -> str | None:
    """The one organization whose users this person manages; None for platform staff."""
    return actor.organization_id if actor.role in ORGANIZATION_ROLES else None


def visible_user(session: Session, actor: UserAccount, user_id: str) -> UserAccount:
    """The user, if this person may see them. Someone in another organization is not found, in the
    same words as an id that does not exist."""
    user = UserRepository(session).get(user_id)
    limit = organization_limit(actor)
    if user is None or (limit is not None and user.organization_id != limit):
        raise NotFoundError("User not found")
    return user


def _check_assignment(
    actor: UserAccount, role: Role | None, organization_id: str | None, *, given: bool
) -> None:
    """An enterprise administrator hands out only accounts of their own organization."""
    limit = organization_limit(actor)
    if limit is None:
        return
    if role is not None and role not in ORGANIZATION_ROLES:
        raise InvalidRequestError("You can only give the enterprise or customer role")
    if given and organization_id != limit:
        raise InvalidRequestError("You can only manage users of your own organization")


def _refuse_self(actor: UserAccount, user_id: str) -> None:
    """Platform staff are protected by the last-administrator rule; an enterprise administrator by
    this one, so they cannot lock themselves out or skip the proof the account page asks for."""
    if organization_limit(actor) is not None and actor.id == user_id:
        raise ConflictError("You cannot do this to your own account: use the Account page")


def add_user(
    session: Session,
    *,
    actor: UserAccount,
    email: str,
    password: str,
    role: Role,
    organization_id: str | None,
    must_change_password: bool = False,
) -> UserAccount:
    _check_assignment(actor, role, organization_id, given=organization_id is not None)
    organization_id = organization_id or organization_limit(actor)
    try:
        user = create_user(
            session,
            email,
            password,
            role,
            organization_id,
            must_change_password=must_change_password,
        )
    except ValueError as error:  # a weak password, a bad address, or the organization rule
        raise InvalidRequestError(str(error)) from None
    session.commit()
    log.info("user_created", user_id=user.id, role=user.role.value, by=actor.id)
    return user


def change_user(
    session: Session,
    *,
    actor: UserAccount,
    user_id: str,
    role: Role | None,
    active: bool | None,
    organization_id: str | None,
    organization_given: bool,
) -> UserAccount:
    users = UserRepository(session)
    current = visible_user(session, actor, user_id)
    _refuse_self(actor, user_id)
    _check_assignment(actor, role, organization_id, given=organization_given)
    new_role = role or current.role
    new_active = current.is_active if active is None else active
    if new_role in ORGANIZATION_ROLES:
        target_org = organization_id if organization_given else current.organization_id
        if target_org is None or OrganizationRepository(session).get(target_org) is None:
            raise InvalidRequestError(f"{ROLE_NAMES[new_role]} needs an existing organization")
    else:
        if organization_given and organization_id is not None:
            raise InvalidRequestError(ONLY_THESE_BELONG)
        target_org = None
    if not users.change(user_id, role=new_role, organization_id=target_org, active=new_active):
        session.rollback()
        raise ConflictError("There must be at least one active administrator")
    if current.is_active and not new_active:
        AuthSessionRepository(session).revoke_all_for_user(user_id, datetime.now(UTC))
    updated = users.get(user_id)
    if updated is None:  # pragma: no cover - the row was just changed
        raise NotFoundError("User not found")
    changes = {
        name: (old, new)
        for name, old, new in (
            ("role", current.role, updated.role),
            ("is_active", current.is_active, updated.is_active),
            ("organization_id", current.organization_id, updated.organization_id),
        )
        if old != new
    }
    if changes:
        record(
            session,
            "user.updated",
            target_type="user",
            target_id=user_id,
            before={name: old for name, (old, _new) in changes.items()},
            after={name: new for name, (_old, new) in changes.items()},
            organization_id=updated.organization_id or current.organization_id,
        )
    session.commit()
    log.info(
        "user_updated",
        user_id=user_id,
        by=actor.id,
        role=updated.role.value,
        previous_role=current.role.value,
        active=updated.is_active,
    )
    return updated


def reset_password(
    session: Session, *, actor: UserAccount, user_id: str, settings: Settings
) -> str:
    """Give a user a new random password that they must change at their next sign-in. Returns it:
    this is the only time it is shown. All their sessions end and any lockout is cleared.

    Refused for somebody who signs in through the identity provider and may not use a password
    (FND-16): it would only end their sessions."""
    users = UserRepository(session)
    target = visible_user(session, actor, user_id)
    _refuse_self(actor, user_id)
    if target.sso_linked and not may_use_password(target, settings):
        raise UsesSingleSignOnError
    temporary = secrets.token_urlsafe(16)
    users.change_password(user_id, hash_password(temporary), must_change=True)
    AuthSessionRepository(session).revoke_all_for_user(user_id, datetime.now(UTC))
    record(  # the new password is never written down: only that it was reset
        session,
        "user.password_reset",
        target_type="user",
        target_id=user_id,
        after={"change_at_next_sign_in": True, "sessions_ended": True},
        organization_id=target.organization_id,
    )
    session.commit()
    log.info("password_reset", user_id=user_id, by=actor.id)
    return temporary


def _by_address(session: Session, email: str) -> UserAccount:
    found = UserRepository(session).get_by_email(normalize_email(email))
    if found is None:
        raise NotFoundError(f"No account has the address {normalize_email(email)}")
    return found


def unlock(session: Session, email: str) -> UserAccount:
    """End the wait after too many failed sign-ins, for somebody at the command line. Changes the
    lock (the count and its end) and nothing else: not the password, and not whether the account is
    switched on. Returns the account as it was."""
    target = _by_address(session, email)
    if target.failed_attempts == 0 and target.locked_until is None:
        return target
    UserRepository(session).clear_login_failures(target.id)
    record(
        session,
        "user.unlocked",
        target_type="user",
        target_id=target.id,
        before={"failed_attempts": target.failed_attempts, "locked_until": target.locked_until},
        after={"failed_attempts": 0, "locked_until": None},
        organization_id=target.organization_id,
    )
    session.commit()
    log.info("user_unlocked", user_id=target.id)
    return target


def set_password(session: Session, email: str, password: str) -> UserAccount:
    """Give an account a new password from the command line. This also works when nobody can sign
    in, e.g. because the server does not start with a published password (auth/published.py). Their
    sessions end."""
    target = _by_address(session, email)
    validate_password_strength(password)
    UserRepository(session).change_password(target.id, hash_password(password), must_change=False)
    AuthSessionRepository(session).revoke_all_for_user(target.id, datetime.now(UTC))
    record(
        session,
        "user.password_reset",
        target_type="user",
        target_id=target.id,
        after={"change_at_next_sign_in": False, "sessions_ended": True},
        organization_id=target.organization_id,
    )
    session.commit()
    log.info("password_set", user_id=target.id)
    return target


def remove_sso_link(session: Session, *, actor: UserAccount, user_id: str) -> UserAccount:
    """Forget which person at the identity provider this account belongs to (FND-16), because it is
    the wrong one or the provider changed. Their sessions end. At their next single sign-on they are
    linked again if the provider confirms the address; one that does not cannot do that."""
    users = UserRepository(session)
    target = visible_user(session, actor, user_id)
    _refuse_self(actor, user_id)
    if not SsoAccountRepository(session).unlink(user_id):
        raise NoSsoLinkError
    AuthSessionRepository(session).revoke_all_for_user(user_id, datetime.now(UTC))
    record(
        session,
        "user.sso_link_removed",
        target_type="user",
        target_id=user_id,
        before={"single_sign_on": True},
        after={"single_sign_on": False, "sessions_ended": True},
        organization_id=target.organization_id,
    )
    session.commit()
    log.info("sso_link_removed", user_id=user_id, by=actor.id)
    updated = users.get(user_id)
    if updated is None:  # pragma: no cover - the row was just changed
        raise NotFoundError("User not found")
    return updated


def reset_mfa(session: Session, *, actor: UserAccount, user_id: str) -> UserAccount:
    """Take a user's authenticator app and recovery codes away, so they enrol again. Their
    sessions end."""
    users = UserRepository(session)
    target = visible_user(session, actor, user_id)
    _refuse_self(actor, user_id)
    UserMfaRepository(session).remove(user_id)
    AuthSessionRepository(session).revoke_all_for_user(user_id, datetime.now(UTC))
    record(
        session,
        "user.mfa_reset",
        target_type="user",
        target_id=user_id,
        before={"mfa_enabled": target.mfa_enabled},
        after={"mfa_enabled": False, "sessions_ended": True},
        organization_id=target.organization_id,
    )
    session.commit()
    log.info("mfa_reset", user_id=user_id, by=actor.id)
    updated = users.get(user_id)
    if updated is None:  # pragma: no cover - the row was just changed
        raise NotFoundError("User not found")
    return updated
