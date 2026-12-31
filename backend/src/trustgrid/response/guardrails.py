"""What no automatic run may do, and what no playbook may touch at all (RSP-03).

Two kinds of rule:

* *Protection* is absolute. The accounts on TRUSTGRID_PROTECTED_ACCOUNTS and
  TRUSTGRID_BREAK_GLASS_ACCOUNTS, the administrators of TRUSTGRID and of the organization in it, and
  the keys and grants of all of these, are left out of every run. Approving does not change that: if
  the way in for an emergency could be closed by a playbook, an attacker would only have to get an
  alert raised about it.
* *Limits* hold back automatic runs: a protected account anywhere behind the incident, a key or
  grant that nobody is known to own, too many targets, too many actions in an hour, more alerts than
  were looked at. A person who approves a run sees the same reasons and may go on.

A name is protected in whatever way it is written: letter case, CORP\\name, name@domain. The names
on both sides are looked up in the directory first, so `Ada King` on the list protects the account
ada.king@corp.example, and so does her employee number. A name that fits several identities protects
them all. In doubt an account is protected.
"""

import unicodedata
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cached_property

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.models import SimulatedTargetRecord
from trustgrid.db.response_repository import ResponseRepository
from trustgrid.detect.names import same_account, split_login
from trustgrid.identity.classifier import Subject, account_keys

HOUR = timedelta(hours=1)
MAX_NAMED = 10  # protected targets named one by one in the reasons


def _plain(name: str) -> str:
    return unicodedata.normalize("NFKC", name).strip().casefold()


@dataclass(frozen=True)
class Somebody:
    """Everything that is known to name one account or person."""

    names: frozenset[str] = frozenset()
    identity_ids: frozenset[str] = frozenset()

    def and_also(self, other: "Somebody") -> "Somebody":
        return Somebody(self.names | other.names, self.identity_ids | other.identity_ids)


NOBODY = Somebody()


def named(*names: object) -> Somebody:
    return Somebody(frozenset(n for n in names if isinstance(n, str) and n.strip()))


class _Names:
    """Names that can be compared with a login in whatever way it is written, without going through
    all of them."""

    def __init__(self) -> None:
        self._holders: dict[str, set[str]] = defaultdict(set)  # name -> whose it is
        self._logins: dict[str, set[str]] = defaultdict(set)  # login without domain -> names

    def add(self, name: str, holder: str) -> None:
        if not (text := _plain(name)):
            return
        self._holders[text].add(holder)
        if (split := split_login(text)) is not None:
            self._logins[split[0]].add(text)

    def holders(self, names: Iterable[str]) -> set[str]:
        """Whose any of these names can be."""
        found: set[str] = set()
        for name in names:
            text = _plain(name)
            found |= self._holders.get(text, set())
            if (split := split_login(text)) is not None:
                for other in self._logins.get(split[0], ()):
                    if same_account(text, other):
                        found |= self._holders[other]
        return found


class Protection:
    """As it is now: make a new one for each decision."""

    def __init__(self, session: Session, settings: Settings, organization_id: str) -> None:
        self._repository = ResponseRepository(session)
        self._organization_id = organization_id
        self._listed = [*settings.protected_accounts, *settings.break_glass_accounts]

    def _identities(self, names: Iterable[str], ids: Iterable[str]) -> dict[str, set[str]]:
        """The names of the identities that can be meant, by their id."""
        parts = set()
        for name in names:
            text = _plain(name)
            split = split_login(text)
            parts.add(text if split is None else split[0])
        rows = self._repository.identities_like(self._organization_id, parts - {""}, ids)
        return {
            row.id: account_keys(
                Subject(row.source, row.external_id, row.name, None, row.raw_attributes or {})
            )
            for row in rows
        }

    @cached_property
    def _known(self) -> _Names:
        """Every name of those that are protected. The holder is why."""
        whole = _Names()
        both = (
            ("a protected account", self._listed),
            (
                "an administrator of TRUSTGRID",
                self._repository.administrators(self._organization_id),
            ),
        )
        for why, names in both:
            for name in names:
                whole.add(name, why)
            directory = self._identities(names, ())
            index = _Names()
            for identity_id, keys in directory.items():
                for key in keys:
                    index.add(key, identity_id)
            for identity_id in index.holders(names):
                for key in directory[identity_id]:
                    whole.add(key, why)
        return whole

    def why(self, people: Mapping[str, Somebody]) -> dict[str, str]:
        """Which of these are protected, and why: `a protected account`."""
        directory = self._identities(
            {n for who in people.values() for n in who.names},
            {i for who in people.values() for i in who.identity_ids},
        )
        index = _Names()
        for identity_id, keys in directory.items():
            for key in keys:
                index.add(key, identity_id)
        found = {}
        for label, who in people.items():
            names = set(who.names)
            for identity_id in index.holders(who.names) | (who.identity_ids & directory.keys()):
                names |= directory[identity_id]
            if reasons := self._known.holders(names):
                found[label] = min(reasons)  # `a protected account` before the other
        return found

    def reasons(
        self,
        targets: Iterable[SimulatedTargetRecord],
        known: Mapping[str, Somebody] | None = None,
    ) -> dict[str, str]:
        """Why each protected one must be left alone, by the target's id. `known` is what else is
        known, from the logs, of who an account or the owner of a key or grant is."""
        people: dict[str, Somebody] = {}
        whose: dict[str, tuple[str, str]] = {}  # label -> target, and the words before `is`
        for target in targets:
            more = (known or {}).get(target.id, NOBODY)
            if target.kind in ("account", "grant"):  # an app can be a protected account itself
                own = f"{target.id}:own"
                people[own] = named(target.ref, target.state.get("app"))
                if target.kind == "account":
                    people[own] = people[own].and_also(more)
                whose[own] = target.id, "this "
            if target.kind in ("grant", "key"):
                owner = f"{target.id}:owner"
                account = target.state.get("account")
                people[owner] = named(account).and_also(more)
                shown = account if isinstance(account, str) and account.strip() else None
                shown = shown or min(more.names, default="")
                whose[owner] = target.id, f"it belongs to {shown}, which "
        found: dict[str, str] = {}
        for label, why in self.why(people).items():
            target_id, words = whose[label]
            found.setdefault(target_id, f"Left alone: {words}is {why}"[:500])
        return found


@dataclass
class Verdict:
    """`reasons` are for whoever decides on the run. `summary` says the same without a name, for
    the incident's own story, which outlives the data of a source that is purged."""

    reasons: list[str] = field(default_factory=list)
    summary: list[str] = field(default_factory=list)

    def add(self, reason: str, summary: str | None = None) -> None:
        self.reasons.append(reason[:500])
        self.summary.append(summary or reason)


def judge(
    session: Session,
    settings: Settings,
    organization_id: str,
    now: datetime,
    *,
    protected: list[str],
    notes: Sequence[tuple[str, str]],
    affected: int,
    actions: int,
    too_many_alerts: bool,
) -> Verdict:
    """Why this must not run on its own. Hold the organization, or two runs that start at once each
    count without the other."""
    found = Verdict()
    for name in protected[:MAX_NAMED]:
        found.reasons.append(f"{name} is protected and is left alone"[:500])
    if (more := len(protected) - MAX_NAMED) > 0:
        found.reasons.append(f"{more} more protected targets are left alone")
    if protected:
        n = len(protected)
        found.summary.append(f"{n} protected target{'' if n == 1 else 's'}")
    found.reasons += [reason[:500] for reason, _ in notes]
    found.summary += dict.fromkeys(summary for _, summary in notes)
    if affected > settings.max_affected:
        found.add(
            f"It acts on {affected} targets, more than the {settings.max_affected} an automatic "
            "run may touch"
        )
    earlier = ResponseRepository(session).automatic_actions(organization_id, now - HOUR)
    if earlier + actions > settings.max_actions_per_hour:
        found.add(
            f"{earlier} automatic actions in the last hour and {actions} more would pass the limit "
            f"of {settings.max_actions_per_hour} an hour"
        )
    if too_many_alerts:
        found.add("The incident has more alerts than were looked at, so targets may be missing")
    return found
