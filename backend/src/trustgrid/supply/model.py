"""What a dependency list holds, once read. Shared by the parsers, the matching and the service."""

from dataclasses import dataclass, field
from typing import Literal

from trustgrid.supply.versions import Ecosystem

ManifestKind = Literal["requirements", "package_lock", "package_json", "cyclonedx"]
DIRECT_ONLY = ("requirements", "package_json")  # these never say what the packages pull in
Severity = Literal["low", "medium", "high", "critical"]
AdvisoryKind = Literal["vulnerable", "malicious"]
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low")  # worst first


@dataclass(frozen=True)
class Package:
    ecosystem: Ecosystem
    name: str  # as the ecosystem compares names
    version: str | None  # None: not pinned to one version
    requirement: str
    pinned: bool
    direct: bool
    dev: bool
    depth: int  # 1: direct; 0: the application itself, kept only when it has install scripts
    path: tuple[str, ...]
    install_script: bool = False  # runs code when it is installed
    package_host: str | None = None  # the host it is downloaded from, when the file says so


@dataclass(frozen=True)
class Problem:
    """Something about the file worth telling. A message about one package starts with its name and
    a colon, so a later search for that package can point to it."""

    line: int | None
    message: str
    left_out: bool = True  # False: only a remark, nothing is missing from the list because of it


@dataclass(frozen=True)
class Manifest:
    kind: ManifestKind
    packages: list[Package]
    problems: list[Problem] = field(default_factory=list)
    problem_count: int = 0  # everything that was left out, listed above or not
    own: Package | None = None  # the application itself, when it runs code on install
