"""Reference lists: what an organization has approved or knows about, for the rules (TEL-05).

People keep some of them (approved tools, planned changes, breached accounts); others are worked
out from the inventory when the rules run (administrators, old keys). Pure code: `reference.py`
reads them from the database.

How a value is compared depends on what it is:
  * always: whatever its case, and `*` at the end of an entry matches any ending;
  * an account: CORP\\ann, ann@corp.example and ann are the same one, but two different domains
    are not (names.same_account);
  * a domain: a host below it as well, so `vendor.example` covers `dl.vendor.example`. A `*` is
    not used here: `vendor.*` would let `vendor.attacker.example` in;
  * a device: with or without its domain.
An entry may hold for one device only (`scope`) and for a limited time.

An unknown list is not an empty one. A list from the inventory is unknown when nothing was
imported, and then neither `in_list` nor `not_in_list` is met: the rule stays silent.
"""

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol

from trustgrid.detect.names import host_of, same_account, split_login, tool_key

Kind = Literal["text", "account", "domain", "device"]
MAX_REMEMBERED = 20_000


class Listed(Protocol):
    """An entry: a stored row, or `ListEntry`."""

    @property
    def value(self) -> str: ...
    @property
    def scope(self) -> str | None: ...
    @property
    def starts_at(self) -> datetime | None: ...
    @property
    def ends_at(self) -> datetime | None: ...


@dataclass(frozen=True, slots=True)
class ListEntry:
    value: str
    scope: str | None = None
    starts_at: datetime | None = None
    ends_at: datetime | None = None


@dataclass(frozen=True)
class ListInfo:
    """A list that people keep."""

    label: str
    description: str
    kind: Kind
    built_in: tuple[str, ...] = ()


# Hosts that only the vendor itself publishes programs on. Left out on purpose: hosts where
# anybody can put a file (github.com, a cloud storage domain) and whole domains that also serve
# files of customers (microsoft.com, google.com).
_VENDORS = (
    "download.microsoft.com", "download.visualstudio.microsoft.com", "packages.microsoft.com",
    "officecdn.microsoft.com", "update.microsoft.com", "windowsupdate.com",
    "delivery.mp.microsoft.com", "code.visualstudio.com", "vscode.download.prss.microsoft.com",
    "dl.google.com", "edgedl.me.gvt1.com", "swcdn.apple.com", "updates.cdn-apple.com",
    "download.mozilla.org", "download-installer.cdn.mozilla.net", "ardownload2.adobe.com",
    "download.oracle.com", "downloads.dell.com", "ftp.hp.com", "download.lenovo.com",
    "downloadmirror.intel.com", "download.nvidia.com", "www.python.org", "nodejs.org",
    "www.7-zip.org", "www.wireshark.org", "winscp.net", "the.earth.li",
    "www.chiark.greenend.org.uk", "download.sysinternals.com", "live.sysinternals.com",
    "download.docker.com", "desktop.docker.com", "downloads.slack-edge.com",
    "awscli.amazonaws.com", "releases.hashicorp.com", "dl.k8s.io",
)  # fmt: skip
_REGISTRIES = (
    "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org",
    "repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org", "rubygems.org",
    "crates.io", "index.crates.io", "static.crates.io", "proxy.golang.org", "sum.golang.org",
    "api.nuget.org", "packagist.org",
)  # fmt: skip

LISTS: dict[str, ListInfo] = {
    "approved_remote_tools": ListInfo(
        "Approved remote tools",
        "Remote-access tools your IT department uses, such as anydesk or teamviewer. DR-018 "
        "reports any other tool, and with an empty list every one. Name a device to approve a "
        "tool only there.",
        "text",
    ),
    "trusted_domains": ListInfo(
        "Trusted domains",
        "Domains you download programs from and upload files to, such as your own and your "
        "vendors'. Hosts below a domain are covered too. DR-014, DR-021 and DR-022 leave them "
        "alone.",
        "domain",
        _VENDORS,
    ),
    "breached_accounts": ListInfo(
        "Breached accounts",
        "Logins found in a password leak. DR-008 reports every successful sign-in by one of them; "
        "with an empty list it stays silent. Remove a login, or give it an end time, once its "
        "password was changed.",
        "account",
    ),
    "approved_changes": ListInfo(
        "Approved changes",
        "Accounts that may make a planned change: the one who does it, or the new account. Give "
        "it a start and an end. DR-004, DR-009, DR-010, DR-016B, DR-019 and "
        "DR-026B leave them alone.",
        "account",
    ),
    "maintenance_windows": ListInfo(
        "Maintenance windows",
        "Accounts or devices that do planned work, such as the account that rotates backups. "
        "DR-014, DR-015, DR-016B, DR-020 and DR-031 leave them alone.",
        "device",
    ),
    "approved_registries": ListInfo(
        "Approved registries",
        "Where your builds may fetch packages from. DR-023 and DR-024 report any other place.",
        "domain",
        _REGISTRIES,
    ),
}
# Worked out from the inventory each time the rules run (see reference.py).
INVENTORY_LISTS: dict[str, Kind] = {
    "old_privileged_keys": "text",
    "old_key_accounts": "account",
    "admin_accounts": "account",
    "dormant_integrations": "account",
    # By its exact name: slack@evil.example is not the app slack.
    "known_integrations": "text",
    "infrastructure_assets": "device",
}
_KINDS: dict[str, Kind] = {**{name: info.kind for name, info in LISTS.items()}, **INVENTORY_LISTS}
LIST_NAMES = frozenset(_KINDS)


def clean_value(name: str, value: str) -> str:
    """The value as it is stored on that list. Raises ValueError with what is wrong with it."""
    text = " ".join(value.split()).lower()
    if not text or not text.isprintable():
        raise ValueError("The value is empty or has characters that cannot be shown")
    if "*" in text[:-1]:
        raise ValueError("`*` can only be the last character: it matches any ending")
    kind = _KINDS[name]
    if kind == "domain":
        host = None if "*" in text else host_of(text)
        if host is None or any(c.isspace() for c in host):
            raise ValueError(
                "This is not a domain. Write it as vendor.example: hosts below it are covered too"
            )
        return host
    if name == "approved_remote_tools" and not text.endswith("*"):
        return tool_key(text) or text
    return text


def _short(device: str) -> str:
    return device.split(".", 1)[0]


def _same_device(one: str, other: str) -> bool:
    return one == other or (("." in one) != ("." in other) and _short(one) == _short(other))


def _same(kind: Kind, entry: str, value: str) -> bool:
    """`entry` and `value` in lower case, without blanks around them."""
    if kind == "domain":
        host, domain = host_of(value), host_of(entry)
        if host is None or domain is None or entry.endswith("*"):
            return False
        return host == domain or host.endswith(f".{domain}")
    if entry == value or (entry.endswith("*") and value.startswith(entry[:-1])):
        return True
    if kind == "account":
        return same_account(entry, value)
    return kind == "device" and _same_device(entry, value)


def _holds(entry: Listed, scope: str | None, at: datetime) -> bool:
    if entry.starts_at is not None and at < entry.starts_at:
        return False
    if entry.ends_at is not None and at > entry.ends_at:
        return False
    if entry.scope is None:
        return True
    return scope is not None and _same_device(entry.scope.strip().lower(), scope.strip().lower())


def is_listed(
    entries: Iterable[Listed],
    value: str,
    *,
    scope: str | None,
    at: datetime,
    kind: Kind = "text",
) -> bool:
    """Whether one of the entries covers the value, on the device `scope` at that moment."""
    wanted = value.strip().lower()
    return bool(wanted) and any(
        _same(kind, entry.value.strip().lower(), wanted) and _holds(entry, scope, at)
        for entry in entries
    )


def _keys(kind: Kind, text: str) -> list[str]:
    """What an entry that covers this value can be filed under."""
    value = text.strip().lower()
    if kind == "domain":
        labels = (host_of(value) or "").split(".")
        return [".".join(labels[n:]) for n in range(len(labels))]
    if kind == "account":
        login = split_login(value)
        return [value] if login is None else [value, login[0]]
    return [value, _short(value)] if kind == "device" else [value]


class _Index:
    """One list, filed so that a look-up reads a few entries and not all of them."""

    def __init__(self, entries: Iterable[Listed], kind: Kind) -> None:
        self._kind = kind
        self._open: list[Listed] = []  # they end in *
        self._filed: dict[str, list[Listed]] = defaultdict(list)
        self._covering: dict[str, list[Listed]] = {}  # answers so far: values come back a lot
        for entry in entries:
            value = entry.value.strip().lower()
            if value.endswith("*"):
                self._open.append(entry)
            elif value:
                filed = [host_of(value) or value] if kind == "domain" else _keys(kind, value)
                for key in set(filed):
                    self._filed[key].append(entry)

    def has(self, value: str, scope: str | None, at: datetime) -> bool:
        covering = self._covering.get(value)
        if covering is None:
            near = [e for key in _keys(self._kind, value) for e in self._filed.get(key, ())]
            wanted = value.strip().lower()
            covering = [
                e
                for e in [*near, *self._open]
                if wanted and _same(self._kind, e.value.strip().lower(), wanted)
            ]
            if len(self._covering) >= MAX_REMEMBERED:
                self._covering.clear()
            self._covering[value] = covering
        return bool(covering) and any(_holds(entry, scope, at) for entry in covering)


Source = Iterable[Listed] | Callable[[], Iterable[Listed] | None]


class ReferenceLists:
    """The lists of one organization. A value may be a function: it is called when a rule first
    needs that list, and returns None when the list is not known. The built-in values of the lists
    people keep are always there."""

    def __init__(self, lists: Mapping[str, Source] | None = None) -> None:
        self._sources = dict(lists or {})
        unknown = set(self._sources) - LIST_NAMES
        if unknown:
            raise ValueError(f"not a reference list: {', '.join(sorted(unknown))}")
        self._entries: dict[str, list[Listed] | None] = {}
        self._indexes: dict[tuple[str, Kind], _Index | None] = {}

    def entries(self, name: str) -> list[Listed] | None:
        """None: the list is not known."""
        if name not in self._entries:
            source = self._sources.get(name)
            given = source() if callable(source) else source
            found = None if given is None else list(given)
            if name in LISTS:
                found = [*(ListEntry(v) for v in LISTS[name].built_in), *(found or [])]
            self._entries[name] = found
        return self._entries[name]

    def has(
        self,
        name: str,
        values: Iterable[str],
        *,
        scope: str | None,
        at: datetime,
        kind: Kind | None = None,
    ) -> bool | None:
        """Whether one of these spellings of a value is on the list; None: the list is not known.
        `kind` says what the value is where the list holds more than one kind."""
        kind = kind or _KINDS[name]
        key = (name, kind)
        if key not in self._indexes:
            entries = self.entries(name)
            self._indexes[key] = None if entries is None else _Index(entries, kind)
        index = self._indexes[key]
        if index is None:
            return None
        return any(index.has(v, scope, at) for v in values)


NO_LISTS = ReferenceLists()  # the built-in values, and nothing anybody added
