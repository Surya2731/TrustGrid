"""Do we use this vendor? (TRM-06) The integrations of one vendor, who answers for them, and what
they can reach.

An integration that is switched off is still listed, marked as such: its old tokens may still work,
and it may have been used until it was switched off. A name that only looks like one on record is
never answered with "no": the vendors that may be meant are given instead. An owner nobody could
check is `unverified`, never `ok`.
"""

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from difflib import SequenceMatcher
from typing import Literal

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.identity.orphan_service import Roster, load_roster
from trustgrid.identity.orphans import account_keys, has_left
from trustgrid.trustmap.scopes import RISK_ORDER, highest_risk
from trustgrid.trustmap.service import Judged, judge_all

_SUGGESTIONS = 5
_ALIKE = 0.85  # one wrong letter in a name of seven
_COMPANY = {
    "ab", "ag", "bv", "co", "com", "company", "corp", "corporation", "gmbh", "inc",
    "incorporated", "io", "limited", "llc", "llp", "ltd", "nv", "oy", "plc", "pty", "sa", "sas",
    "srl",
}  # fmt: skip
_COMMON = {
    "a", "and", "api", "app", "apps", "bot", "cloud", "connector", "data", "for", "integration",
    "of", "service", "services", "sync", "the", "tools", "webhook",
}  # fmt: skip
Verdict = Literal["affected", "off", "clear", "unknown"]


@dataclass(frozen=True)
class AffectedIntegrationView:
    id: str
    organization_id: str
    organization: str
    name: str
    vendor: str
    source: str
    enabled: bool
    owner: str | None
    owner_state: str  # ok, none, departed or unverified
    scopes: list[str]
    risk: str
    last_used: datetime | None


@dataclass(frozen=True)
class VendorAnswer:
    vendor: str
    affected: bool
    message: str
    integrations_checked: int
    verdict: Verdict
    suggestions: list[str] = field(default_factory=list)
    items: list[AffectedIntegrationView] = field(default_factory=list)


def person_state(who: str | None, organization_id: str, roster: Roster, now: datetime) -> str:
    """What the HR roster of that organization says about somebody."""
    if not who or not who.strip():
        return "none"
    people = roster.match(organization_id, account_keys(who.strip(), {}))
    left = [has_left(p, now) for p in people]
    if not left or (any(left) and not all(left)):
        return "unverified"
    return "departed" if all(left) else "ok"


def owner_state(judged: Judged, roster: Roster, now: datetime) -> str:
    """The judgement already made; a switched-off integration is not judged, so ask the roster."""
    if judged.analysis.ownership != "not_judged":
        return judged.analysis.ownership
    return person_state(judged.row.owner, judged.row.organization_id, roster, now)


def vendor_key(text: str) -> str:
    """What makes two spellings one vendor: full-width letters, accents written in two ways,
    capitals and extra spaces make no difference."""
    folded = unicodedata.normalize("NFKC", text).casefold()
    return " ".join(unicodedata.normalize("NFKC", folded).split())


def same_vendor(judged: Sequence[Judged], vendor: str) -> list[Judged]:
    wanted = vendor_key(vendor)
    return [j for j in judged if wanted and vendor_key(j.row.vendor) == wanted]


def _telling_words(key: str) -> list[str]:
    """Without company forms, and without words that say nothing when they stand alone."""
    words = re.findall(r"\w+", key.replace("'", "").replace("’", ""))
    while len(words) > 1 and words[-1] in _COMPANY:
        words.pop()
    return words


def _alike(left: str, right: str) -> bool:
    """Could these be two names of one thing? Better one suggestion too many than a wrong "no"."""
    a, b = _telling_words(left), _telling_words(right)
    if not a or not b:
        return False
    shared = set(a) & set(b)
    if shared - _COMMON and (shared == set(a) or shared == set(b)):
        return True  # Salesloft and Salesloft Drift
    one, other = sorted(("".join(a), "".join(b)), key=len)
    if one == other or (len(one) >= 4 and one not in _COMMON and other.startswith(one)):
        return True  # Sales-loft, SalesloftHQ
    if len(one) < 5:
        return False
    likeness = SequenceMatcher(None, one, other, autojunk=False)
    return (
        likeness.real_quick_ratio() >= _ALIKE
        and likeness.quick_ratio() >= _ALIKE
        and likeness.ratio() >= _ALIKE
    )


def similar_vendors(judged: Sequence[Judged], vendor: str) -> list[str]:
    """Other vendors on record that may be the one meant: by a similar name, or because one of
    their integrations is called that."""
    wanted = vendor_key(vendor)
    if not wanted:
        return []
    names: dict[str, tuple[str, set[str]]] = {}
    for j in judged:
        key = vendor_key(j.row.vendor)
        if key != wanted:
            names.setdefault(key, (j.row.vendor.strip(), {key}))[1].add(vendor_key(j.row.name))
    found = [shown for shown, known in names.values() if any(_alike(wanted, k) for k in known)]
    return sorted(found, key=str.casefold)[:_SUGGESTIONS]


def not_found(vendor: str, judged: Sequence[Judged]) -> tuple[Verdict, str, list[str]]:
    """The verdict when no integration is from this vendor, why, and what may have been meant."""
    if not vendor:
        return "unknown", "This could not be checked: type the name of a vendor.", []
    if not judged:
        return (
            "unknown",
            "This could not be checked: no list of integrations has been loaded yet, so it does "
            "not mean you are safe.",
            [],
        )
    close = similar_vendors(judged, vendor)
    if close:
        return (
            "unknown",
            f"Unknown: nothing on record is from a vendor called exactly {vendor}. Did you mean "
            f"{' or '.join(close)}?",
            close,
        )
    if len(judged) == 1:
        return "clear", f"No: the only integration on record is not from {vendor}.", []
    return (
        "clear",
        f"No: none of the {len(judged):,} integrations on record is from {vendor}.",
        [],
    )


def _found(vendor: str, matches: Sequence[Judged]) -> str:
    on = sum(1 for j in matches if j.row.enabled)
    total = len(matches)
    if not on:
        what = (
            f"the only integration from {vendor} is switched off"
            if total == 1
            else f"all {total:,} integrations from {vendor} are switched off"
        )
        return (
            f"Not live: {what}. Old tokens and keys may still work, so check that they were "
            "revoked, and what was reached before."
        )
    message = f"Yes: {on:,} integration{'s' if on != 1 else ''} from {vendor} "
    message += "is in use" if on == 1 else "are in use"
    if total > on:
        off = total - on
        message += f", and {off:,} more {'is' if off == 1 else 'are'} switched off"
    ownerless = sum(1 for j in matches if j.analysis.ownership in ("none", "departed"))
    if ownerless:
        who = "It has" if on == 1 else f"{ownerless:,} of those in use "
        if on > 1:
            who += "has" if ownerless == 1 else "have"
        message += f". {who} no owner"
        message += " who still works here"
    return message + "."


def vendor_affected(
    session: Session, settings: Settings, vendor: str, now: datetime
) -> VendorAnswer:
    judged, _ = judge_all(session, settings, now)
    asked = vendor.strip()
    matches = same_vendor(judged, asked)
    if not matches:
        verdict, message, close = not_found(asked, judged)
        return VendorAnswer(asked, False, message, len(judged), verdict, close)
    roster = load_roster(session)
    names = {o.id: o.name for o, _ in OrganizationRepository(session).list_with_counts()}
    items = [
        AffectedIntegrationView(
            id=j.row.id,
            organization_id=j.row.organization_id,
            organization=names.get(j.row.organization_id, j.row.organization_id),
            name=j.row.name,
            vendor=j.row.vendor,
            source=j.row.source,
            enabled=j.row.enabled,
            owner=j.row.owner,
            owner_state=owner_state(j, roster, now),
            scopes=list(j.row.scopes or []),
            risk=highest_risk(j.scopes),
            last_used=j.row.last_used,
        )
        for j in matches
    ]
    items.sort(
        key=lambda i: (
            not i.enabled, -RISK_ORDER.index(i.risk), i.name.casefold(), i.id,
        )
    )  # fmt: skip
    shown = matches[0].row.vendor.strip()  # as it is recorded, not as it was typed
    message, close = _found(shown, matches), similar_vendors(judged, asked)
    if close:
        message += f" Similar names on record: {', '.join(close)}."
    verdict = "affected" if any(j.row.enabled for j in matches) else "off"
    return VendorAnswer(shown, True, message, len(judged), verdict, close, items)
