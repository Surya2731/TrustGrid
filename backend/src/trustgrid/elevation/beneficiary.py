"""Whose account is it? Nobody approves access for themselves, whoever asked for it (IDN-14).

A user of TRUSTGRID is known by an email address. An account is theirs when that address is its
login, or one of the names and addresses it carries, or when the account is linked (IDN-09) to one
of which that is true. A login without a domain, or CORP\\ann, can be anybody's with that name, and
then it counts as theirs: somebody else can approve it. Two accounts an analyst said belong to
different people are not linked. Links on names alone are guesses and do not count.
"""

import unicodedata
from collections import defaultdict
from collections.abc import Collection, Iterable

from sqlalchemy.orm import Session

from trustgrid.db.repositories import CorrelationDecisionRepository, IdentityRepository
from trustgrid.detect.names import same_account
from trustgrid.identity.classifier import Subject, account_keys
from trustgrid.identity.correlation import Account, Decision, correlate
from trustgrid.identity.correlation_service import accounts_of
from trustgrid.identity.orphans import KEY_ATTRIBUTES


def _plain(name: str) -> str:
    return unicodedata.normalize("NFKC", name).strip().casefold()


def _theirs(names: Iterable[str], email: str) -> bool:
    return any(_plain(n) == email or same_account(_plain(n), email) for n in names)


def _around(
    account: Account,
    by_email: dict[tuple[str, str], list[Account]],
    confirmed: dict[str, set[str]],
    by_id: dict[str, Account],
) -> list[Account]:
    """Everything that any chain of links reaches. What an analyst said against it comes later."""
    found, waiting = {account.identity_id: account}, [account]
    while waiting:
        one = waiting.pop()
        near = [a for e in one.emails for a in by_email[(one.organization_id, e)]]
        near += [by_id[i] for i in confirmed.get(one.identity_id, ()) if i in by_id]
        for other in near:
            if other.identity_id not in found:
                found[other.identity_id] = other
                waiting.append(other)
    return list(found.values())


def own_accounts(session: Session, identity_ids: Collection[str], email: str) -> set[str]:
    """Which of these accounts belong to the person with this address."""
    email = _plain(email)
    mine = set()
    identities = IdentityRepository(session)
    for identity_id in identity_ids:
        identity = identities.get(identity_id)
        if identity is None:
            continue
        attributes = identity.raw_attributes
        names = account_keys(
            Subject(identity.source, identity.external_id, "", None, attributes)
        ) | {
            value
            for name, value in attributes.items()
            if name.lower().replace("_", "") in KEY_ATTRIBUTES and isinstance(value, str)
        }
        if _theirs(names, email) or _plain(identity.name) == email:
            mine.add(identity_id)
    rest = set(identity_ids) - mine
    if not rest:
        return mine

    accounts = accounts_of(session)
    by_id = {a.identity_id: a for a in accounts}
    by_email: dict[tuple[str, str], list[Account]] = defaultdict(list)
    for account in accounts:
        for address in account.emails:
            by_email[(account.organization_id, address)].append(account)
    decisions = [
        Decision(a, b, "linked" if d == "linked" else "unlinked")
        for a, b, d in CorrelationDecisionRepository(session).all()
    ]
    confirmed: dict[str, set[str]] = defaultdict(set)
    for d in decisions:
        if d.decision == "linked":
            confirmed[d.a].add(d.b)
            confirmed[d.b].add(d.a)
    for identity_id in rest & by_id.keys():
        near = _around(by_id[identity_id], by_email, confirmed, by_id)
        if len(near) == 1:
            continue
        # The product's own rule decides which of these links hold.
        for person in correlate(near, decisions).people:
            if any(a.identity_id == identity_id for a in person.accounts) and any(
                _theirs({a.external_id, *a.emails}, email) for a in person.accounts
            ):
                mine.add(identity_id)
    return mine
