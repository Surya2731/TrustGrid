"""Is this version covered by that advisory? (TRM-08) Pure code.

A pinned package is compared version by version. A package that is not pinned is a set of versions
it may end up as: when that set meets the affected one the answer is "may be", never "is" and
never silence. The same goes for a pinned version nobody can compare.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache

from trustgrid.supply.advisories import Advisory, AffectedRange, Catalog
from trustgrid.supply.model import SEVERITIES, Package
from trustgrid.supply.names import allowed_versions
from trustgrid.supply.versions import (
    Ecosystem,
    Span,
    contains,
    overlap,
    same_version,
    version_key,
    without_local,
)


@dataclass(frozen=True)
class Match:
    advisory: Advisory
    certain: bool
    fixed_in: str | None  # for the line of releases this version is on


def _span(ecosystem: Ecosystem, r: AffectedRange) -> Span:
    end = r.fixed or r.last_affected
    return Span(
        None if r.introduced is None else version_key(ecosystem, r.introduced),
        True,
        None if end is None else version_key(ecosystem, end),
        r.fixed is None,
    )


@lru_cache(maxsize=4096)
def _spans(advisory: Advisory) -> tuple[tuple[Span, str | None], ...]:
    return tuple((_span(advisory.ecosystem, r), r.fixed) for r in advisory.ranges)


def _fix(advisory: Advisory, fixed: str | None) -> str | None:
    """The first good version. The end of one range can lie inside another."""
    while fixed is not None:
        key = version_key(advisory.ecosystem, fixed)
        if key is None:
            break
        inside = [f for span, f in _spans(advisory) if contains(span, key)]
        if not inside:
            break
        fixed = inside[0]  # always a later version, so this ends
    return fixed


def match_version(advisory: Advisory, version: str) -> Match | None:
    """One exact version."""
    key = version_key(advisory.ecosystem, without_local(advisory.ecosystem, version))
    if key is None:  # such as the old pytz "2004d": only an exact listing can be sure
        if any(same_version(advisory.ecosystem, version, v) for v in advisory.versions):
            return Match(advisory, True, None)
        return Match(advisory, False, None) if advisory.ranges else None
    for span, fixed in _spans(advisory):
        if contains(span, key):
            return Match(advisory, True, _fix(advisory, fixed))
    if any(version_key(advisory.ecosystem, v) == key for v in advisory.versions):
        return Match(advisory, True, None)
    return None


def match_requirement(advisory: Advisory, requirement: str) -> Match | None:
    """A requirement that may end up as one of several versions."""
    allowed = allowed_versions(advisory.ecosystem, requirement)
    hit = False
    fix: str | None = None
    for span, fixed in _spans(advisory):  # in order, so the fix of the newest line is kept
        if any(overlap(span, a) for a in allowed):
            hit, fix = True, fixed
    if not hit:
        keys = (version_key(advisory.ecosystem, v) for v in advisory.versions)
        # a listed version nobody can read may be one of those allowed
        hit = any(k is None or any(contains(a, k) for a in allowed) for k in keys)
    return Match(advisory, False, _fix(advisory, fix)) if hit else None


def match_package(package: Package, advisories: Iterable[Advisory]) -> list[Match]:
    """What is wrong with one package, worst first."""
    found = [
        match
        for advisory in advisories
        if (
            match := match_requirement(advisory, package.requirement)
            if package.version is None
            else match_version(advisory, package.version)
        )
    ]
    found.sort(key=lambda m: (SEVERITIES.index(m.advisory.severity), m.advisory.id))
    return found


def match_all(packages: Iterable[Package], catalog: Catalog) -> list[tuple[Package, Match]]:
    return [
        (package, match)
        for package in packages
        if (known := catalog.for_package(package.ecosystem, package.name))
        for match in match_package(package, known)
    ]
