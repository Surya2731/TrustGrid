"""What is new or changed between two lists of one application (TRM-09). Pure code."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from trustgrid.supply.model import Package
from trustgrid.supply.versions import Ecosystem, version_key

ChangeKind = Literal["new", "version_changed"]


@dataclass(frozen=True)
class Change:
    ecosystem: Ecosystem
    name: str
    kind: ChangeKind
    from_version: str | None
    to_version: str | None  # None: not pinned


def _versions(
    packages: Iterable[Package],
) -> dict[tuple[Ecosystem, str], dict[str | None, None]]:
    found: dict[tuple[Ecosystem, str], dict[str | None, None]] = defaultdict(dict)
    for p in sorted(packages, key=lambda p: p.depth):  # the copy nearest the top first
        found[(p.ecosystem, p.name)][p.version] = None
    return found


def changes_between(before: Iterable[Package], after: Iterable[Package]) -> list[Change]:
    """Versions that were not there before, one entry each. A version that went away is no news,
    and neither is an edited range: a package that is not pinned has no version to compare."""
    old, changes = _versions(before), []
    for (ecosystem, name), versions in _versions(after).items():
        known = old.get((ecosystem, name))
        added = [v for v in versions if known is None or v not in known]
        if known is None:
            changes += [Change(ecosystem, name, "new", None, v) for v in added]
            continue
        # the version that made way, or else the newest there was
        gone = [v for v in known if v is not None and v not in versions]
        rest = sorted(
            (v for v in known if v is not None),
            key=lambda v: version_key(ecosystem, v) or (),
            reverse=True,
        )
        previous = [*gone, *rest]
        changes += [
            Change(
                ecosystem,
                name,
                "version_changed",
                previous[min(n, len(previous) - 1)] if previous else None,
                v,
            )
            for n, v in enumerate(added)
        ]
    return sorted(changes, key=lambda c: (c.kind, c.ecosystem, c.name, c.to_version or ""))
