"""What the parsers share: safe decoding, limits, and the walk that finds shortest paths."""

import codecs
import json
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Any

from trustgrid.core.errors import InvalidFileError
from trustgrid.supply.model import Package, Problem
from trustgrid.supply.names import PUBLIC_REGISTRIES, canonical, clean, valid_name
from trustgrid.supply.versions import MAX_VERSION, Ecosystem, version_key

MAX_PACKAGES = 20_000  # in one file; the largest real lockfiles hold a few thousand
MAX_LINKS = 200_000  # "a needs b" lines in one file
MAX_PROBLEMS = 200  # listed one by one; the rest are counted
_PATH_START, _PATH_END = 12, 11  # of a very long path, the names kept at each end


def decode(data: bytes) -> str:
    """UTF-8, or UTF-16 when it says so (PowerShell writes `pip freeze > file` that way)."""
    utf16 = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    try:
        text = data.decode("utf-16" if utf16 else "utf-8-sig")
    except UnicodeDecodeError:
        raise InvalidFileError("bad_encoding", "The file is not UTF-8 text") from None
    if "\x00" in text:
        raise InvalidFileError("bad_encoding", "The file is not text")
    return text


def load_object(text: str) -> dict[str, Any]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        raise InvalidFileError(
            "bad_json",
            f"The file is not valid JSON: line {error.lineno}, column {error.colno}: {error.msg}",
            line=error.lineno,
        ) from None
    except RecursionError:
        raise InvalidFileError("too_deep", "The JSON is nested too deeply to read") from None
    except ValueError:  # a number thousands of digits long
        raise InvalidFileError("bad_json", "The file holds a number too long to read") from None
    if not isinstance(document, dict):
        raise InvalidFileError("bad_shape", "The JSON must be an object ({...}) at the top")
    return document


class Problems:
    """What was left out and why, and remarks. The first ones are kept, the rest counted."""

    def __init__(self) -> None:
        self._kept: list[Problem] = []
        self._more = 0
        self._remarks = 0
        self.left_out = 0

    def add(
        self, message: str, line: int | None = None, *, name: str | None = None, count: int = 1
    ) -> None:
        """Something is missing from the list. `name`: the package, when it is known which."""
        if self.left_out < MAX_PROBLEMS:
            self._kept.append(Problem(line, f"{clean(name, 80)}: {message}" if name else message))
        else:
            self._more += 1
        self.left_out += count

    def remark(self, message: str, line: int | None = None) -> None:
        """Worth knowing, but nothing is missing because of it."""
        if self._remarks < MAX_PROBLEMS:
            self._kept.append(Problem(line, message, left_out=False))
        else:
            self._more += 1
        self._remarks += 1

    def all(self) -> list[Problem]:
        if not self._more:
            return self._kept
        return [*self._kept, Problem(None, f"And {self._more} more like these", left_out=False)]


class PackageSet:
    """Every package once per version, at the first (so the shortest) path it is added with."""

    def __init__(self) -> None:
        self._found: dict[tuple[Any, ...], Package] = {}

    def add(self, package: Package) -> None:
        version: Any = package.requirement
        if package.version is not None:
            plain = version_key(package.ecosystem, package.version)
            version = plain or package.version
        key = (package.ecosystem, package.name, package.pinned, version)
        before = self._found.get(key)
        if before is None:
            if len(self._found) >= MAX_PACKAGES:
                raise InvalidFileError(
                    "too_many_packages", f"The file lists more than {MAX_PACKAGES:,} packages"
                )
            self._found[key] = package
            return
        host = before.package_host
        if package.package_host and (host is None or host in PUBLIC_REGISTRIES):
            host = package.package_host  # one copy from an unusual place is the one to know of
        self._found[key] = replace(
            before,
            dev=before.dev and package.dev,  # False: needed in production after all
            install_script=before.install_script or package.install_script,
            package_host=host,
        )

    def all(self) -> list[Package]:
        return list(self._found.values())


INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")  # npm runs these by itself
_UNNAMED = "(this application)"


def the_application(name: object) -> Package:
    """The application itself, which runs code when it is installed."""
    title = clean(name, 80) if isinstance(name, str) else ""
    title = title if title and valid_name("npm", title) else _UNNAMED
    return Package("npm", title, None, "*", False, False, False, 0, (title,), True)


def usable(ecosystem: Ecosystem, name: object, version: object = None) -> bool:
    """Can this name and version be stored and compared?"""
    if not isinstance(name, str) or not valid_name(ecosystem, name):
        return False
    return version is None or (isinstance(version, str) and _plain_version(version))


def _plain_version(version: str) -> bool:
    return 0 < len(version) <= MAX_VERSION and all(
        c.isascii() and (c.isalnum() or c in ".+!_-") for c in version
    )


@dataclass
class Node:
    """One installed copy of a package, or a component of an SBOM."""

    title: str  # how it is named in a path
    ecosystem: Ecosystem | None  # None: nothing to check (another ecosystem, a git address)
    name: str
    version: str | None
    dev: bool = False
    requirement: str | None = None  # what the file says, when it is not what the parent asked for
    install_script: bool = False
    package_host: str | None = None


@dataclass(frozen=True)
class Missing:
    """Something asked for that the file does not hold: kept, as not pinned."""

    ecosystem: Ecosystem
    name: str


Edge = tuple[str | Missing, str]  # a node's id (or what is missing) and the text that asked for it


def _extend(path: tuple[str, ...], title: str) -> tuple[str, ...]:
    if len(path) < _PATH_START + _PATH_END:
        return (*path, title)
    return (*path[:_PATH_START], "…", *path[-(_PATH_END - 1) :], title)


def walk(
    nodes: dict[str, Node],
    roots: Sequence[tuple[str | Missing, str, bool]],
    edges: Callable[[str], Iterable[Edge]],
    problems: Problems,
) -> list[Package]:
    """Breadth first from the direct dependencies, so each package is met at its shortest path.
    Each node is visited once, so a circle ends. Nodes nothing leads to are shown as direct."""
    packages = PackageSet()
    seen: set[str] = set()
    queue: deque[tuple[str | Missing, str, bool, int, tuple[str, ...]]] = deque(
        (target, asked, dev, 1, ()) for target, asked, dev in roots
    )
    links = 0

    def drain() -> None:
        nonlocal links
        while queue:
            target, asked, dev, depth, above = queue.popleft()
            if isinstance(target, Missing):
                name = canonical(target.ecosystem, target.name)
                packages.add(
                    Package(
                        target.ecosystem, name, None, clean(asked) or "*", False, depth == 1,
                        dev, depth, _extend(above, name),
                    )
                )  # fmt: skip
                continue
            if target in seen:
                continue
            seen.add(target)
            node = nodes[target]
            path = _extend(above, node.title)
            if node.ecosystem is not None:
                text = clean(node.requirement or asked or node.version or "") or "*"
                packages.add(
                    Package(
                        node.ecosystem, node.name, node.version, text, node.version is not None,
                        depth == 1, node.dev, depth, path, node.install_script, node.package_host,
                    )
                )  # fmt: skip
            for child, wanted in edges(target):
                links += 1
                if links > MAX_LINKS:
                    raise InvalidFileError(
                        "too_many_links", f"The file has more than {MAX_LINKS:,} dependency links"
                    )
                if isinstance(child, Missing) or child not in seen:
                    queue.append((child, wanted, node.dev, depth + 1, path))

    drain()
    lost: list[str] = []
    for node_id, node in nodes.items():
        if node_id in seen or node.ecosystem is None:
            continue
        lost.append(node.name)
        queue.append((node_id, "", node.dev, 1, ()))
        drain()
    if lost:
        shown = ", ".join(lost[:5]) + (f" and {len(lost) - 5} more" if len(lost) > 5 else "")
        problems.remark(
            f"The file does not say what needs {shown}, so "
            f"{'it is' if len(lost) == 1 else 'they are'} shown as direct"
        )
    return packages.all()
