"""package-lock.json (lockfileVersion 1, 2 and 3) and package.json (TRM-07).

A lockfile is read into a flat table of installed copies, keyed by where each sits
(`node_modules/a/node_modules/b`), and what each asks for is looked up the way Node does: in its own
folder first, then in each folder above. Versions 2 and 3 are written that way; version 1 is a tree
and is turned into the same table.
"""

from collections.abc import Iterable, Iterator
from typing import Any

from trustgrid.core.errors import InvalidFileError
from trustgrid.supply.model import Manifest, Package
from trustgrid.supply.names import MAX_NAME, clean, host_of, npm_alias
from trustgrid.supply.parsers.common import (
    INSTALL_SCRIPTS,
    MAX_LINKS,
    MAX_PACKAGES,
    Edge,
    Missing,
    Node,
    PackageSet,
    Problems,
    the_application,
    usable,
    walk,
)
from trustgrid.supply.versions import exact_npm

_IN = "node_modules/"
_MAX_NESTING = 30  # copies inside copies; npm itself flattens the tree
_MAX_PLACE = 4000  # characters in the place of one copy
_ELSEWHERE = ("git", "http:", "https:", "file:", "link:", "workspace:", "portal:", "patch:")
_MAX_PLACES = 10_000_000  # characters in all places together; a real lockfile needs far fewer
_FROM_ELSEWHERE = "comes from an address, a git repository or a folder, not from the npm registry"


def _table(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _is_elsewhere(spec: str) -> bool:
    return spec.startswith(_ELSEWHERE) or (":" in spec or "/" in spec) and spec[:4] != "npm:"


def _asked(value: object) -> str:
    """The range somebody asked for, without repeating an address (it can hold a password)."""
    if not isinstance(value, str):
        return "*"
    return "another source" if _is_elsewhere(value) else clean(value) or "*"


def _split(place: str) -> tuple[str, str]:
    """`a/node_modules/b` as (a, b). A folder of the repository itself sits right below the top."""
    cut = place.rfind(_IN)
    return ("", place) if cut < 0 else (place[:cut].rstrip("/"), place[cut + len(_IN) :])


class _Lock:
    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.wants: dict[str, list[tuple[str, str, bool]]] = {}  # (name, range, must exist)
        self.links: set[str] = set()  # places that link to a folder of this repository
        self.problems = Problems()
        self._copies: dict[str, dict[int, str]] | None = None
        self._folders: dict[str, int] = {"": 0}  # every folder has a number, 0 is the top
        self._up: list[int] = [0]  # the folder above each
        self._told: set[str] = set()  # what is missing is listed once, not for everyone who asks
        self._size = 0

    def add(self, place: str, name: str, version: object, dev: bool) -> None:
        if len(self.nodes) > MAX_PACKAGES * 2:  # many copies of one version are one package
            raise InvalidFileError("too_many_packages", "The lockfile lists too many packages")
        self._grow(place)
        shown = clean(name, 80)
        alias = npm_alias(version) if isinstance(version, str) else None
        if alias:  # lockfile 1 writes an alias as its version
            name, version = alias
        if not usable("npm", name):
            self.problems.add(f'"{shown}" is not a valid npm package name, so it was left out')
            self.nodes[place] = Node(shown or "?", None, shown, None, dev)
        elif isinstance(version, str) and _is_elsewhere(version):
            self.problems.add(f"{_FROM_ELSEWHERE}, so it was left out", name=shown)
            self.nodes[place] = Node(name, None, name, None, dev)
        elif not usable("npm", name, version) or version is None:
            self.problems.remark(f"{shown} has no readable version, so it counts as not pinned")
            self.nodes[place] = Node(name, "npm", name, None, dev, "*")
        else:
            self.nodes[place] = Node(name, "npm", name, str(version), dev)

    def _grow(self, place: str) -> None:
        self._size += len(place)
        if self._size > _MAX_PLACES:  # a small file can describe very long places
            raise InvalidFileError("too_deep", "This lockfile is nested too deeply to read")

    def want(self, place: str, value: object, *, required: bool = True) -> None:
        for name, asked in _table(value).items():
            self.wants.setdefault(place, []).append((name, _asked(asked), required))

    def _folder(self, place: str) -> int:
        """The number of a folder. Paths are long and many, so each is kept once and the way up
        is a list of numbers."""
        new = []
        while place not in self._folders:
            new.append(place)
            place = _split(place)[0]
        number = self._folders[place]
        for folder in reversed(new):
            if folder not in self.nodes:  # those are counted already
                self._grow(folder)
            self._up.append(number)
            number = self._folders[folder] = len(self._up) - 1
        return number

    def _index(self) -> dict[str, dict[int, str]]:
        """Package folder name -> the folders that hold a copy -> that copy. Built once, when
        everything has been read."""
        found: dict[str, dict[int, str]] = {}
        for place in (*self.nodes, *self.links):
            base, name = _split(place)
            found.setdefault(name, {})[self._folder(base)] = place
        return found

    def resolve(self, place: str, name: str) -> str | None:
        """The copy Node would load for `name` from `place`; None when there is none."""
        if self._copies is None:
            self._copies = self._index()
        copies = self._copies.get(name)
        if copies is None:
            return None
        folder = self._folder(place)
        while folder not in copies:  # up one folder at a time
            if not folder:
                return None
            folder = self._up[folder]
        return copies[folder]

    def edges(self, place: str) -> Iterator[Edge]:
        for name, asked, required in self.wants.get(place, ()):
            found = self.resolve(place, name)
            if found in self.links:
                continue  # part of the project itself: what it needs is already direct
            if found is not None:
                yield found, "" if asked == "another source" else asked
            elif required:
                alias = npm_alias(asked)
                real = alias[0] if alias else name
                if asked == "another source":
                    self._missing(real, f"{_FROM_ELSEWHERE}, and is not in the lockfile")
                elif not usable("npm", real):
                    self._missing(real, "is not a valid npm package name, so it was left out")
                else:
                    self._missing(
                        real,
                        "asked for but not in the lockfile, so it counts as not pinned; run "
                        "`npm install` to bring the lockfile up to date",
                    )
                    yield Missing("npm", real), asked

    def _missing(self, name: str, why: str) -> None:
        if name not in self._told:
            self._told.add(name)
            self.problems.add(why, name=clean(name, 80) or "?")

    def direct(self, places: Iterable[str]) -> list[tuple[str | Missing, str, bool]]:
        return [(target, asked, False) for place in places for target, asked in self.edges(place)]


def _nested_too_deep(place: str) -> bool:
    return len(place) > _MAX_PLACE or place.count(_IN) > _MAX_NESTING


def _read_flat(lock: _Lock, entries: dict[str, Any]) -> list[str]:
    """Lockfile 2 and 3. Returns the places that belong to the project itself."""
    own: list[str] = []
    linked: dict[str, object] = {}
    deep = 0
    for place, entry in entries.items():
        if not isinstance(entry, dict):
            lock.problems.add(f'The entry "{clean(place, 80)}" is not readable, so it was left out')
            continue
        if _nested_too_deep(place):
            deep += 1
            continue
        installed = place.rfind(_IN)
        if installed < 0:  # the project, or a workspace folder in it
            own.append(place)
            for kind in ("dependencies", "devDependencies", "optionalDependencies"):
                lock.want(place, entry.get(kind))
            lock.want(place, entry.get("peerDependencies"), required=False)
            continue
        if entry.get("link") is True:
            lock.links.add(place)
            linked[place[installed + len(_IN) :]] = entry.get("resolved")
            continue
        real = entry.get("name")
        name = real if isinstance(real, str) else place[installed + len(_IN) :]
        lock.add(place, name, entry.get("version"), entry.get("dev") is True)
        node = lock.nodes[place]
        node.install_script = entry.get("hasInstallScript") is True
        node.package_host = host_of(entry.get("resolved"))
        lock.want(place, entry.get("dependencies"))
        lock.want(place, entry.get("optionalDependencies"), required=False)
        lock.want(place, entry.get("peerDependencies"), required=False)
    for name, folder in linked.items():
        if folder not in entries:
            lock.problems.add(
                "a link to a folder that is not in the lockfile, so it was left out", name=name
            )
    _tell_deep(lock, deep)
    return own


def _tell_deep(lock: _Lock, deep: int) -> None:
    if deep:
        what = "1 package is" if deep == 1 else f"{deep:,} packages are"
        lock.problems.add(f"{what} nested too deeply to read, so left out", count=deep)


def _read_tree(lock: _Lock, top: dict[str, Any]) -> None:
    """Lockfile 1. A list of what is still to read, not recursion, so depth cannot hurt."""
    waiting: list[tuple[str, dict[str, Any]]] = [("", top)]
    deep = 0
    while waiting:
        base, entries = waiting.pop()
        for name, entry in entries.items():
            if not isinstance(entry, dict):
                lock.problems.add(f'The entry "{clean(name, 80)}" is not readable: left out')
                continue
            if len(name) > MAX_NAME:
                lock.problems.add(
                    f'"{clean(name, 80)}..." is not a valid npm package name: left out'
                )
                continue
            place = f"{base}/{_IN}{name}" if base else _IN + name
            if _nested_too_deep(place):
                deep += 1
                continue
            lock.add(place, name, entry.get("version"), entry.get("dev") is True)
            lock.nodes[place].package_host = host_of(entry.get("resolved"))
            lock.want(place, entry.get("requires"))
            inner = _table(entry.get("dependencies"))
            if inner:
                waiting.append((place, inner))
    _tell_deep(lock, deep)


def _guess_direct(lock: _Lock) -> list[tuple[str | Missing, str, bool]]:
    """Lockfile 1 does not say which packages are direct: those no other package asks for."""
    needed: set[str] = set()
    links = 0
    for place in lock.wants:
        for target, _ in lock.edges(place):
            links += 1
            if isinstance(target, str):
                needed.add(target)
        if links > MAX_LINKS:
            break  # walk() refuses the file with the reason
    lock.problems.remark(
        "This lockfile does not say which packages are direct. Those that no other package needs "
        "are shown as direct; send a lockfile from npm 7 or later for the exact answer"
    )
    return [
        (place, "", False) for place in lock.nodes if place.count(_IN) == 1 and place not in needed
    ]


def parse_package_lock(document: dict[str, Any]) -> Manifest:
    if "lockfileVersion" not in document:
        raise InvalidFileError("bad_shape", "This is not a package-lock.json: no lockfileVersion")
    if document["lockfileVersion"] not in (1, 2, 3):
        raise InvalidFileError(
            "unsupported_version", "Only lockfileVersion 1, 2 and 3 of package-lock.json are known"
        )
    lock = _Lock()
    entries, tree = document.get("packages"), document.get("dependencies")
    if isinstance(entries, dict):
        own = _read_flat(lock, entries)
        roots = lock.direct(own) if own else _guess_direct(lock)
    elif isinstance(tree, dict):
        _read_tree(lock, tree)
        roots = _guess_direct(lock) if lock.nodes else []
    elif entries is None and tree is None:
        roots = []  # a project with no dependencies
    else:
        raise InvalidFileError("bad_shape", "The package list in this lockfile is not readable")
    packages = walk(lock.nodes, roots, lock.edges, lock.problems)
    top = _table(_table(entries).get(""))
    itself = the_application(top.get("name")) if top.get("hasInstallScript") is True else None
    return Manifest("package_lock", packages, lock.problems.all(), lock.problems.left_out, itself)


def parse_package_json(document: dict[str, Any]) -> Manifest:
    """Direct dependencies only: a package.json does not know what they pull in."""
    packages, problems = PackageSet(), Problems()
    for kind in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
        listed = document.get(kind)
        if listed is None:
            continue
        if not isinstance(listed, dict):
            raise InvalidFileError("bad_shape", f'"{kind}" must be an object of names and versions')
        for name, spec in listed.items():
            shown = clean(name, 80)
            if not isinstance(spec, str):
                problems.add("has no readable version range, so it was left out", name=shown)
                continue
            alias = npm_alias(spec.strip())
            real, wanted = alias or (name, spec.strip())
            if alias is None and _is_elsewhere(wanted):
                problems.add(f"{_FROM_ELSEWHERE}, so it was left out", name=shown)
                continue
            if not usable("npm", real):
                problems.add(f'"{shown}" is not a valid npm package name, so it was left out')
                continue
            exact = exact_npm(wanted)
            if exact is not None and not usable("npm", real, exact):
                exact = None
            packages.add(
                Package(
                    "npm", real, exact, clean(spec) or "*", exact is not None, True,
                    kind == "devDependencies", 1, (real,),
                )
            )  # fmt: skip
    scripts = _table(document.get("scripts"))
    runs = any(isinstance(s := scripts.get(n), str) and s.strip() for n in INSTALL_SCRIPTS)
    own = the_application(document.get("name")) if runs else None
    return Manifest("package_json", packages.all(), problems.all(), problems.left_out, own)
