"""The advisories we match against: the ones shipped with the product and the user's own (TRM-08).

Both are JSON in the shape osv.dev publishes, so a record downloaded there can be dropped into the
folder as it is. A file holds one record, a list of them, or {"advisories": [...]}. Every record is
checked before use; a bad one is reported and skipped, and the others still count. What a bad one
was about is remembered as far as it can be read, because an answer it could have changed is not a
"no". The folder is looked at on every request and read again only when something in it changed, so
a new advisory applies at once. Nothing is ever fetched.

A record of the user's own replaces a shipped one with the same id; two of the user's own with one
id are put together. An advisory that gives no severity counts as high (critical when it is
malware): unknown must not look harmless.
"""

import json
import threading
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.supply.model import SEVERITIES, AdvisoryKind, Severity
from trustgrid.supply.names import canonical, clean, valid_name
from trustgrid.supply.versions import MAX_VERSION, Ecosystem, version_key

log = get_logger("trustgrid.supply")
BUNDLED = Path(__file__).resolve().parent / "bundled" / "advisories.json"
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_FILES = 10_000
_ECOSYSTEMS: dict[str, Ecosystem] = {"pypi": "pypi", "npm": "npm"}
_SEVERITIES: dict[str, Severity] = {
    "LOW": "low",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}


@dataclass(frozen=True)
class AffectedRange:
    introduced: str | None  # None: from the very first version
    fixed: str | None = None  # the first version that is fine again
    last_affected: str | None = None  # or the last one that is not


@dataclass(frozen=True)
class Advisory:
    """One advisory for one package."""

    id: str
    aliases: tuple[str, ...]
    ecosystem: Ecosystem
    package: str
    kind: AdvisoryKind
    severity: Severity
    title: str
    ranges: tuple[AffectedRange, ...]
    versions: tuple[str, ...]


@dataclass(frozen=True)
class FileProblem:
    """A record, or a whole file, that could not be read. None: nobody can say what it was about."""

    file: str
    message: str
    names: frozenset[str] | None = None  # its id and other names, casefolded
    packages: frozenset[tuple[str, str]] | None = None  # (ecosystem, name in lower case)

    def may_be_called(self, name: str) -> bool:
        return self.names is None or name.strip().casefold() in self.names

    def may_be_about(self, packages: Iterable[tuple[str, str]]) -> bool:
        return self.packages is None or any((e, n.lower()) in self.packages for e, n in packages)


@dataclass
class Catalog:
    advisories: list[Advisory]
    problems: list[FileProblem] = field(default_factory=list)
    by_package: dict[tuple[str, str], list[Advisory]] = field(init=False)
    _by_name: dict[str, list[Advisory]] = field(init=False)
    _spelled: dict[tuple[str, str], set[str]] = field(init=False)

    def __post_init__(self) -> None:
        self.by_package = defaultdict(list)
        self._by_name = defaultdict(list)
        self._spelled = defaultdict(set)
        for advisory in self.advisories:
            self._spelled[(advisory.ecosystem, advisory.package.lower())].add(advisory.package)
            self.by_package[(advisory.ecosystem, advisory.package)].append(advisory)
            for name in {n.casefold() for n in (advisory.id, *advisory.aliases)}:
                self._by_name[name].append(advisory)

    def for_package(self, ecosystem: str, name: str) -> list[Advisory]:
        return self.by_package.get((ecosystem, name), [])

    def about(self, ecosystem: str, name: str) -> list[Advisory]:
        """For a name somebody typed: in any case (JSONStream)."""
        spelled = self._spelled.get((ecosystem, name.lower()), set())
        return [a for package in sorted(spelled) for a in self.for_package(ecosystem, package)]

    def named(self, name: str) -> list[Advisory]:
        """By id or by any other name it has (a CVE), in any case."""
        return self._by_name.get(name.strip().casefold(), [])


# The shape of a file (what we use of it; anything else in a record is ignored) ------------------
class _PackageIn(BaseModel):
    ecosystem: str = Field(max_length=100)
    name: str = Field(min_length=1, max_length=255)


class _EventIn(BaseModel):
    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None
    limit: str | None = None


class _RangeIn(BaseModel):
    type: str = "ECOSYSTEM"
    events: list[_EventIn] = Field(min_length=1, max_length=2000)


class _AffectedIn(BaseModel):
    package: _PackageIn | None = None  # OSV leaves it out for entries that name only a repository
    ranges: list[_RangeIn] = []
    versions: list[str] = []


class _DetailsIn(BaseModel):
    severity: str | None = None
    kind: AdvisoryKind | None = None


class _RecordIn(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    aliases: list[str] | None = None
    summary: str | None = None
    details: str | None = None
    withdrawn: str | None = None
    affected: list[_AffectedIn] = []
    database_specific: _DetailsIn | None = None


def _ranges(ecosystem: Ecosystem, events: list[_EventIn]) -> list[AffectedRange]:
    """Pair every "introduced" with the "fixed" or "last_affected" that ends it."""
    points: list[tuple[Any, int, str]] = []
    order = {"fixed": 0, "introduced": 1, "last_affected": 2}  # at the same version
    for event in events:
        given = [(k, v) for k, v in event.model_dump().items() if v is not None]
        if len(given) != 1 or given[0][0] == "limit":
            raise ValueError("each event needs one of introduced, fixed or last_affected")
        name, text = given[0]
        key = () if text == "0" and name == "introduced" else version_key(ecosystem, text)
        if key is None:
            raise ValueError(f"{clean(text, 40)!r} is not a version of this ecosystem")
        points.append((key, order[name], text))
    points.sort(key=lambda p: (p[0], p[1]))
    found: list[AffectedRange] = []
    start: str | None = None
    for _key, what, text in points:
        if what == 1:
            start = start or text
        elif start is not None:
            begin = None if start == "0" else start
            found.append(
                AffectedRange(begin, text, None) if what == 0 else AffectedRange(begin, None, text)
            )
            start = None
        else:
            raise ValueError("a range must start with introduced")
    if start is not None:
        found.append(AffectedRange(None if start == "0" else start))
    return found


def _advisories(record: _RecordIn) -> list[Advisory]:
    """One record can be about several packages. Other ecosystems are none of our business."""
    if record.withdrawn:
        return []
    extra = record.database_specific or _DetailsIn()
    names = [record.id, *(record.aliases or [])]
    malware = extra.kind == "malicious" or any(n.upper().startswith("MAL-") for n in names)
    kind: AdvisoryKind = "malicious" if malware else "vulnerable"
    severity: Severity = "critical" if malware else "high"
    if extra.severity:
        if extra.severity.upper() not in _SEVERITIES:
            raise ValueError("severity must be low, medium, high or critical")
        severity = _SEVERITIES[extra.severity.upper()]
    merged: dict[tuple[Ecosystem, str], tuple[list[AffectedRange], list[str]]] = {}
    for affected in record.affected:
        known = _ECOSYSTEMS.get(affected.package.ecosystem.lower()) if affected.package else None
        if affected.package is None or known is None:
            continue
        name = canonical(known, affected.package.name)
        if not valid_name(known, name):
            raise ValueError(f"{clean(name, 40)!r} is not a package name")
        spans = [
            r for given in affected.ranges if given.type.upper() != "GIT"
            for r in _ranges(known, given.events)
        ]  # fmt: skip
        if not spans and not affected.versions:
            raise ValueError("an affected package needs ranges or versions")
        if any(not v or len(v) > MAX_VERSION for v in affected.versions):
            raise ValueError("a listed version is empty or too long")
        ranges, versions = merged.setdefault((known, name), ([], []))
        ranges.extend(spans)
        versions.extend(affected.versions)
    title = clean(record.summary or record.details or record.id, 200)
    return [
        Advisory(
            id=clean(record.id, 64),
            aliases=tuple(sorted({clean(a, 64) for a in record.aliases or []})),
            ecosystem=ecosystem,
            package=name,
            kind=kind,
            severity=severity,
            title=title,
            ranges=_in_order(ecosystem, ranges),
            versions=_listed(ecosystem, versions),
        )
        for (ecosystem, name), (ranges, versions) in merged.items()
    ]


def _in_order(ecosystem: Ecosystem, ranges: Iterable[AffectedRange]) -> tuple[AffectedRange, ...]:
    def place(r: AffectedRange) -> tuple[Any, ...]:
        start = () if r.introduced is None else version_key(ecosystem, r.introduced) or ()
        return start, r.fixed or "", r.last_affected or ""

    return tuple(sorted(ranges, key=place))


def _listed(ecosystem: Ecosystem, versions: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(set(versions), key=lambda v: (version_key(ecosystem, v) or (), v)))


def _why(error: ValidationError) -> str:
    first = error.errors()[0]
    place = ".".join(str(p) for p in first["loc"])
    return f"{place}: {first['msg']}" if place else str(first["msg"])


def _what_it_was(record: object) -> tuple[frozenset[str] | None, frozenset[tuple[str, str]] | None]:
    """The names and the packages of a record that cannot be used, as far as they can be read."""
    if not isinstance(record, dict):
        return None, None
    names: frozenset[str] | None = None
    aliases = record.get("aliases") or []
    if isinstance(aliases, list) and all(isinstance(n, str) for n in (record.get("id"), *aliases)):
        names = frozenset(n.strip().casefold() for n in (record["id"], *aliases))
    packages = set()
    affected = record.get("affected")
    for entry in affected if isinstance(affected, list) and affected else [None]:
        package = entry.get("package") if isinstance(entry, dict) else None
        if isinstance(entry, dict) and package is None:
            continue  # allowed: it names only a repository
        ecosystem, name = (
            (package.get("ecosystem"), package.get("name"))
            if isinstance(package, dict)
            else (None, None)
        )
        if not isinstance(ecosystem, str) or not isinstance(name, str):
            return names, None
        known = _ECOSYSTEMS.get(ecosystem.lower())
        if known is not None:
            packages.add((known, canonical(known, name).lower()))
    return names, frozenset(packages)


def read_file(path: Path) -> tuple[list[tuple[str, list[Advisory]]], list[FileProblem]]:
    """(record id, its advisories) for every good record, and the bad ones. Raises ValueError with
    what is wrong when the file as a whole cannot be read."""
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
    try:
        content = json.loads(path.read_bytes().decode("utf-8-sig"))
    except RecursionError:
        raise ValueError("nested too deeply") from None
    except json.JSONDecodeError as error:
        raise ValueError(f"not valid JSON (line {error.lineno}: {error.msg})") from None
    except UnicodeDecodeError:
        raise ValueError("not UTF-8 text") from None
    if isinstance(content, dict) and "advisories" in content:
        content = content["advisories"]
    records = content if isinstance(content, list) else [content]
    found, problems = [], []
    for number, record in enumerate(records, 1):
        try:
            read = _RecordIn.model_validate(record)
            found.append((read.id, _advisories(read)))
        except ValueError as error:  # a ValidationError is one too
            name = record.get("id") if isinstance(record, dict) else None
            label = clean(str(name), 64) if name else f"record {number}"
            why = _why(error) if isinstance(error, ValidationError) else str(error)
            problems.append(FileProblem(path.name, f"{label}: {why}", *_what_it_was(record)))
    return found, problems


def _merged(records: list[list[Advisory]]) -> list[Advisory]:
    """Several records with one id say one thing between them: everything in any of them counts."""
    everything = [a for record in records for a in record]
    if len(records) == 1 or not everything:
        return everything
    aliases = tuple(sorted({alias for a in everything for alias in a.aliases}))
    severity = min((a.severity for a in everything), key=SEVERITIES.index)
    malware = any(a.kind == "malicious" for a in everything)
    by_package: dict[tuple[Ecosystem, str], list[Advisory]] = defaultdict(list)
    for a in everything:
        by_package[(a.ecosystem, a.package)].append(a)
    return [
        replace(
            same[0],
            aliases=aliases,
            severity=severity,
            kind="malicious" if malware else "vulnerable",
            ranges=_in_order(ecosystem, {r for a in same for r in a.ranges}),
            versions=_listed(ecosystem, {v for a in same for v in a.versions}),
        )
        for (ecosystem, _), same in by_package.items()
    ]


@lru_cache(maxsize=1)
def bundled() -> dict[str, list[Advisory]]:
    """The shipped ones. A mistake in them is ours, so it is not skipped but raised."""
    found, problems = read_file(BUNDLED)
    if problems:
        raise ValueError(problems[0].message)
    return dict(found)


_Signature = tuple[tuple[str, int, int, int], ...]


def _signature(folder: Path) -> tuple[_Signature, bool]:
    """The files there now, and whether there were too many to read."""
    try:
        files = sorted(p for p in folder.iterdir() if p.suffix.lower() == ".json")
        kept = []
        for path in files[:MAX_FILES]:
            if path.is_file():
                info = path.stat()
                kept.append((path.name, info.st_mtime_ns, info.st_size, info.st_ino))
        return tuple(kept), len(files) > MAX_FILES
    except OSError:  # no such folder is the normal case
        return (), False


def _load(folder: Path, signature: _Signature, too_many: bool) -> Catalog:
    own: dict[str, list[list[Advisory]]] = defaultdict(list)
    problems: list[FileProblem] = []
    if too_many:
        problems.append(FileProblem("", f"only the first {MAX_FILES:,} files are read"))
    for name, *_ in signature:
        try:
            found, bad = read_file(folder / name)
        except (OSError, ValueError) as error:
            message = "cannot be opened" if isinstance(error, OSError) else str(error)
            problems.append(FileProblem(name, message))
            log.warning("advisory_file_skipped", file=name, reason=message)
            continue
        for record_id, advisories in found:
            own[record_id].append(advisories)
        if bad:
            problems.extend(bad)
            log.warning("advisory_records_skipped", file=name, count=len(bad), first=bad[0].message)
    records = {**bundled(), **{i: _merged(given) for i, given in own.items()}}
    return Catalog([a for given in records.values() for a in given], problems)


_lock = threading.Lock()
_loaded: dict[Path, tuple[_Signature, Catalog]] = {}


def load_catalog(folder: Path) -> Catalog:
    """Everything known right now: the shipped advisories and those in `folder`."""
    signature, too_many = _signature(folder)
    with _lock:
        held = _loaded.get(folder)
        if held is not None and held[0] == signature:
            return held[1]
        catalog = _load(folder, signature, too_many)
        if len(_loaded) > 8:  # one folder in practice; tests use many
            _loaded.clear()
        _loaded[folder] = (signature, catalog)
        return catalog


def catalog_for(settings: Settings) -> Catalog:
    return load_catalog(settings.advisories_dir or settings.data_dir / "advisories")


def in_words(values: Iterable[str], limit: int = 8) -> str:
    """ "1, 2 and 3"."""
    items = list(values)
    if len(items) > limit:
        return ", ".join(items[:limit]) + f" and {len(items) - limit} more"
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def describe_affected(advisory: Advisory) -> str:
    """The affected versions as a person would say them."""
    parts = []
    for r in advisory.ranges:
        if r.fixed is not None:
            parts.append(
                f"below {r.fixed}" if r.introduced is None else f"{r.introduced} to below {r.fixed}"
            )
        elif r.last_affected is not None:
            if r.introduced == r.last_affected:
                parts.append(f"only {r.introduced}")
            elif r.introduced is None:
                parts.append(f"{r.last_affected} and older")
            else:
                parts.append(f"{r.introduced} to {r.last_affected}")
        else:
            parts.append("every version" if r.introduced is None else f"{r.introduced} and newer")
    if not parts:
        return f"only {in_words(advisory.versions)}"
    return "; ".join(parts)


def fixed_in(advisory: Advisory) -> str | None:
    """The first good versions, one for each line of releases that has one."""
    fixes = [r.fixed for r in advisory.ranges if r.fixed is not None]
    return ", ".join(dict.fromkeys(fixes)) if fixes else None
