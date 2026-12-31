"""The accounts an incident is about, each once and with what happened to it (RSP-09). Pure code.

An account that an attacker makes never acts itself, so those that were acted on count as well.
Logs write one account in several ways; all of them are shown, so nobody has to trust our guess.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from trustgrid.db.report_repository import Names
from trustgrid.detect.names import split_login, target_account
from trustgrid.incidents.describe import AlertFacts, label_of
from trustgrid.incidents.privacy import HIDDEN, LABEL

ACTED, CHANGED, FAILED, NAMED = "acted", "changed", "failed", "named"
MOST_SPELLINGS = 5
# Words of an action that leave the account another one than before.
_CHANGES = frozenset(
    {
        "create", "created", "add", "added", "invite", "invited", "grant", "granted", "assign",
        "assigned", "attach", "attached", "detach", "detached", "put", "set", "reset", "change",
        "changed", "update", "updated", "modify", "modified", "enable", "enabled", "disable",
        "disabled", "activate", "activated", "deactivate", "deactivated", "suspend", "suspended",
        "unsuspend", "unsuspended", "lock", "locked", "unlock", "unlocked", "delete", "deleted",
        "remove", "removed", "revoke", "revoked", "rotate", "rotated", "enroll", "enrolled",
        "restore", "restored", "register", "registered", "elevate", "elevated",
    }
)  # fmt: skip
_READS = frozenset({"list", "get", "describe", "view", "read", "lookup", "search"})


@dataclass
class _Account:
    names: dict[str, str] = field(default_factory=dict)  # as written, by its lower case
    marks: set[str] = field(default_factory=set)

    def take(self, other: "_Account") -> None:
        for key, name in other.names.items():
            self.names.setdefault(key, name)
        self.marks |= other.marks

    @property
    def shown(self) -> list[str]:
        """The one that says most of whose it is first."""
        return sorted(
            self.names.values(), key=lambda n: ("@" not in n, "\\" not in n, n.casefold())
        )

    @property
    def what(self) -> str:
        if CHANGED in self.marks:
            changed = "was created or changed"
            return f"acted, and {changed}" if ACTED in self.marks else changed
        if ACTED in self.marks:
            return "acted"
        return "only failed attempts" if FAILED in self.marks else "named in an alert"

    @property
    def order(self) -> int:
        """Those that were changed first: a long list is cut, and they matter most."""
        return next(n for n, m in enumerate((CHANGED, ACTED, FAILED, NAMED)) if m in self.marks)


def _changes(action: str) -> bool:
    words = re.split(r"[^a-z]+", action.lower())
    return _READS.isdisjoint(words) and not _CHANGES.isdisjoint(words)


def _domain(name: str) -> str:
    return (split_login(name) or ("", ""))[1]


def _merged(found: Iterable[_Account]) -> list[_Account]:
    """CORP\\ann, ann@corp.example and `ann` are one account. But where two companies have an ann,
    these stay two, and `ann` alone stays by itself: it could be either."""
    out: list[_Account] = []
    by_login: dict[str, list[_Account]] = {}
    nameless: dict[str, _Account] = {}
    for one in found:
        logins = {login[0] for n in one.names.values() if (login := split_login(n))}
        if len(logins) == 1:
            by_login.setdefault(logins.pop(), []).append(one)
        elif logins:  # several under one id
            out.append(one)
        else:  # two lines that say the same would help nobody
            nameless.setdefault(one.shown[0].casefold(), _Account()).take(one)
    for same in by_login.values():
        # The first part of a domain is what Windows calls it: CORP for corp.example.
        domains = [{d for n in one.names.values() if (d := _domain(n))} for one in same]
        full = {d for ds in domains for d in ds if "." in d}
        short = {d for ds in domains for d in ds} - full
        if len(full) <= 1 and len({d.split(".")[0] for d in full} | short) <= 1:
            for other in same[1:]:
                same[0].take(other)
            out.append(same[0])
            continue
        groups: dict[str, _Account] = {}
        for one, mine in zip(same, domains, strict=True):
            fits = {d for d in full if any(m in (d, d.split(".")[0]) for m in mine)}
            whose = fits or mine
            key = next(iter(whose)) if len(whose) == 1 else "\0".join(sorted(whose))
            if key in groups:
                groups[key].take(one)
            else:
                groups[key] = one
        out += groups.values()
    return [*out, *nameless.values()]


def accounts_of(names: Names, alerts: Iterable[AlertFacts]) -> list[str]:
    """One line for each account. `names` is what the events of the alerts say."""
    alerts = list(alerts)
    found: dict[str, _Account] = {}

    def add(key: str, name: str, mark: str) -> None:
        one = found.setdefault(key.casefold(), _Account())
        one.names.setdefault(name.casefold(), name)
        one.marks.add(mark)

    ids: dict[str, str] = {}  # the name an id acts under
    for actor_id, shown, failed in sorted(names.actors):
        shown = shown or actor_id
        # `unknown` is not somebody's id, so it ties no names together.
        known = split_login(actor_id) is not None
        if known and shown.casefold() != actor_id.casefold():
            ids.setdefault(actor_id.casefold(), shown)
        key, mark = f"id {actor_id}" if known else shown, FAILED if failed else ACTED
        add(key, shown, mark)
        if known and ("@" in actor_id or "\\" in actor_id) and not actor_id.startswith("arn:"):
            add(key, actor_id, mark)  # a login says more than the name of a person
    for target, action, failed in sorted(names.targets):
        acts = target.casefold() in ids or f"id {target.casefold()}" in found
        add(
            f"id {target}" if acts else target,
            ids.get(target.casefold(), target),
            CHANGED if _changes(action) and not failed else NAMED,
        )
    for alert in alerts:
        if HIDDEN in alert.evidence:
            continue
        who, entity = label_of(alert), alert.entity.lower()
        if f"user:{who.lower()}" in alert.correlation_keys:
            add(who, who, NAMED)
        for target in map(str, alert.evidence.get("targets", ())):
            # A package or a file has the name of its alert too, but does not say whose it is.
            if ("@" in target or "\\" in target) and target_account(target) == entity:
                add(target, target, NAMED)
    if not found:  # the events are gone, and nothing in the alerts is surely an account
        labels = sorted({label_of(a) for a in alerts}, key=str.casefold)
        return [e if e == LABEL else f"{e} (named in an alert)" for e in labels]
    lines = []
    for one in sorted(_merged(found.values()), key=lambda a: (a.order, a.shown[0].casefold())):
        first, *rest = one.shown
        also = f"; also seen as {', '.join(rest[:MOST_SPELLINGS])}" if rest else ""
        lines.append(f"{first} ({one.what}{also})")
    return lines
