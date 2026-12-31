"""The same person in more than one directory (IDN-09).

Accounts in AD, the identity provider, cloud and SaaS often belong to one person, and nobody can
see it. This links them, with three kinds of evidence and a rule that a guess is never a merge:

  exact_email  a shared email address (any case) between accounts of different sources.
               Confidence 1.0, linked automatically.
  confirmed    an analyst said these two are the same person. Confidence 1.0.
  name_match   the names agree: the same first and last name (0.85), a first initial and the same
               last name, like j.smith and John Smith (0.80), or a near spelling, like Jon and
               John (about 0.75). Only ever a CANDIDATE (shown with its confidence for an analyst
               to confirm), never linked on its own: names collide. Each is reduced when the
               departments differ (0.15) or when a name is shared by other accounts in the same
               directory, which usually means different people (0.30); one that falls under the
               candidate threshold is not shown at all.

An analyst's "not the same person" is kept and wins over every rule, on every run, also when two
accounts are joined through a third. Accounts are only compared inside their own organization
and, for links, between different sources. Only people are correlated: the caller leaves out
machines and AI agents. The answer does not depend on the order of the input.
"""

import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Literal

DEFAULT_CANDIDATE_THRESHOLD = 0.6
DEFAULT_MERGE_THRESHOLD = 0.95
_SPLIT = re.compile(r"[\s._\-]+")
_NON_WORD = re.compile(r"[^a-z0-9]+")
_BLOCK = 2  # accounts are only compared when their last names start with the same letters
_DEPARTMENT_PENALTY = 0.15
_COLLISION_PENALTY = 0.30

Method = Literal["exact_email", "confirmed", "name_match"]


@dataclass(frozen=True)
class Account:
    identity_id: str
    organization_id: str
    source: str
    external_id: str
    name: str
    emails: frozenset[str] = frozenset()
    department: str | None = None
    enabled: bool = True


@dataclass(frozen=True)
class Decision:
    """An analyst's word about two accounts."""

    a: str
    b: str
    decision: Literal["linked", "unlinked"]


@dataclass(frozen=True)
class Link:
    a: str
    b: str
    method: Method
    confidence: float
    reason: str


@dataclass(frozen=True)
class Person:
    id: str
    name: str
    accounts: list[Account]
    sources: list[str]
    links: list[Link]
    mixed_status: bool  # enabled in one directory and switched off in another


@dataclass(frozen=True)
class Correlation:
    people: list[Person]
    candidates: list[Link] = field(default_factory=list)


def _ascii(text: str) -> str:
    return "".join(
        ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch)
    ).lower()


def name_tokens(name: str, external_id: str) -> list[str]:
    """The words of a person's name, lower case and without accents or trailing digits. Uses the
    display name; when that is empty or only repeats the login, the part of the login before @."""
    shown = name.strip()
    source = shown if shown and shown.lower() != external_id.strip().lower() else external_id
    source = source.split("@", 1)[0]
    words = (_NON_WORD.sub("", _ascii(w)).rstrip("0123456789") for w in _SPLIT.split(source))
    return [w for w in words if w]


def _pair(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a < b else (b, a)


@dataclass(frozen=True)
class _Name:
    first: str
    last: str
    full: tuple[str, ...]


def _name_of(account: Account) -> _Name | None:
    words = name_tokens(account.name, account.external_id)
    return _Name(words[0], words[-1], tuple(words)) if len(words) >= 2 else None


def _score(a: _Name, b: _Name) -> tuple[float, str] | None:
    """How well two names agree, with the words for the reason; None if they do not."""
    last = SequenceMatcher(None, a.last, b.last).ratio()
    if last < 0.9:
        return None
    if a.full == b.full:
        return 0.85, "the same name"
    short, long_ = sorted((a.first, b.first), key=len)
    if len(short) == 1 and long_.startswith(short) and a.last == b.last:
        return 0.80, f"a first initial and the same last name ({a.first} and {b.first})"
    first = SequenceMatcher(None, a.first, b.first).ratio()
    if first >= 0.8 and a.first[0] == b.first[0]:
        return round(0.5 + 0.3 * min(first, last), 2), "a near spelling of the same name"
    return None


def correlate(
    accounts: Iterable[Account],
    decisions: Sequence[Decision] = (),
    *,
    candidate_threshold: float = DEFAULT_CANDIDATE_THRESHOLD,
    merge_threshold: float = DEFAULT_MERGE_THRESHOLD,
) -> Correlation:
    """People (every account in exactly one) and the candidate links still to be confirmed."""
    everyone = sorted(accounts, key=lambda a: (a.organization_id, a.identity_id))
    by_id = {a.identity_id: a for a in everyone}
    unlinked = {_pair(d.a, d.b) for d in decisions if d.decision == "unlinked"}
    confirmed = {_pair(d.a, d.b) for d in decisions if d.decision == "linked"}

    edges: dict[tuple[str, str], Link] = {}

    def propose(link: Link) -> None:
        key = _pair(link.a, link.b)
        if key in unlinked or link.a not in by_id or link.b not in by_id:
            return
        if key not in edges or edges[key].confidence < link.confidence:
            edges[key] = Link(key[0], key[1], link.method, link.confidence, link.reason)

    # the same email, in different sources of one organization
    holders: dict[tuple[str, str], list[Account]] = defaultdict(list)
    for account in everyone:
        for email in account.emails:
            holders[(account.organization_id, email)].append(account)
    for (_org, email), group in sorted(holders.items()):
        for i, first in enumerate(group):
            for second in group[i + 1 :]:
                if first.source != second.source:
                    propose(Link(first.identity_id, second.identity_id, "exact_email", 1.0,
                                 f"the same email address ({email})"))  # fmt: skip
    for a_id, b_id in sorted(confirmed):
        if a_id in by_id and b_id in by_id:
            propose(Link(a_id, b_id, "confirmed", 1.0, "confirmed by an analyst"))

    # names: candidates, blocked by the start of the last name, compared across sources only
    names = {a.identity_id: n for a in everyone if (n := _name_of(a)) is not None}
    shared: dict[tuple[str, str, tuple[str, ...]], int] = defaultdict(int)
    for a in everyone:
        if a.identity_id in names:
            shared[(a.organization_id, a.source, names[a.identity_id].full)] += 1
    blocks: dict[tuple[str, str], list[Account]] = defaultdict(list)
    for a in everyone:
        if a.identity_id in names:
            blocks[(a.organization_id, names[a.identity_id].last[:_BLOCK])].append(a)
    scored: list[Link] = []
    for _key, group in sorted(blocks.items()):
        for i, first in enumerate(group):
            for second in group[i + 1 :]:
                if first.source == second.source:
                    continue
                found = _score(names[first.identity_id], names[second.identity_id])
                if found is None:
                    continue
                confidence, why = found
                notes = [why]
                if first.department and second.department and first.department != second.department:
                    confidence -= _DEPARTMENT_PENALTY
                    notes.append("different departments")
                crowded = [
                    x
                    for x in (first, second)
                    if shared[(x.organization_id, x.source, names[x.identity_id].full)] > 1
                ]
                if crowded:
                    confidence -= _COLLISION_PENALTY
                    notes.append("another account in the same directory has this name")
                confidence = round(confidence, 2)
                if confidence >= candidate_threshold:
                    scored.append(
                        Link(first.identity_id, second.identity_id, "name_match",
                             min(confidence, merge_threshold - 0.01), "; ".join(notes))
                    )  # fmt: skip

    # cluster the links that are certain, highest confidence first, never joining two accounts
    # an analyst separated
    parent: dict[str, str] = {a.identity_id: a.identity_id for a in everyone}
    members: dict[str, set[str]] = {i: {i} for i in parent}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    kept: list[Link] = []
    for link in sorted(edges.values(), key=lambda link: (-link.confidence, link.a, link.b)):
        ra, rb = find(link.a), find(link.b)
        if ra == rb:
            kept.append(link)
            continue
        if any(_pair(x, y) in unlinked for x in members[ra] for y in members[rb]):
            continue
        parent[rb] = ra
        members[ra] |= members.pop(rb)
        kept.append(link)

    candidates = sorted(
        (
            link
            for link in scored
            if _pair(link.a, link.b) not in edges
            and _pair(link.a, link.b) not in unlinked
            and find(link.a) != find(link.b)
        ),
        key=lambda link: (-link.confidence, link.a, link.b),
    )
    candidates = list({_pair(c.a, c.b): c for c in candidates}.values())

    people: list[Person] = []
    for root, ids in members.items():
        group = sorted((by_id[i] for i in ids), key=lambda a: (a.source, a.identity_id))
        links = sorted(
            (link for link in kept if find(link.a) == root),
            key=lambda link: (-link.confidence, link.a, link.b),
        )
        people.append(
            Person(
                id=min(ids),
                name=max((a.name for a in group), key=lambda n: (len(n), n)),
                accounts=group,
                sources=sorted({a.source for a in group}),
                links=links,
                mixed_status=len({a.enabled for a in group}) > 1,
            )
        )
    people.sort(key=lambda p: (-len(p.accounts), p.name.lower(), p.id))
    return Correlation(people, candidates)
