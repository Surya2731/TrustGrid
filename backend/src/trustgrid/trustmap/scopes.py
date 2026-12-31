"""Map the scope names of different providers onto common risk categories (TRM-01).

An integration holds scopes: strings such as `Mail.ReadWrite` (Microsoft), `https://mail.google.com/`
(Google), `chat:write` (Slack) or `repo` (GitHub). Every provider names them differently, so each
is mapped to a category (what it touches: mail, files, users and groups, ...), an access level
(read, write, admin) and a risk level (low, medium, high, critical).

Exact, known names are listed first (they include the few that break the general pattern). A name
that is not listed is split into words (`Mail.ReadWrite` is mail, read, write) and judged by its
verb and its subject. A name that is neither listed nor made of words we know is `unknown`:
unknown is never read as low, and never as high. Later checks (TRM-04) build on this.

Pure code: no database, no clock, no settings.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

RiskLevel = Literal["unknown", "low", "medium", "high", "critical"]
Category = Literal[
    "profile", "offline", "calendar", "data", "chat", "mail", "files", "code", "directory",
    "cloud", "full_access", "other",
]  # fmt: skip
Access = Literal["read", "write", "admin"]
RISK_ORDER: tuple[RiskLevel, ...] = ("unknown", "low", "medium", "high", "critical")

# category -> access -> risk
_MATRIX: dict[str, dict[str, RiskLevel]] = {
    "profile": {"read": "low", "write": "medium", "admin": "high"},
    "offline": {"read": "low", "write": "low", "admin": "low"},
    "calendar": {"read": "low", "write": "medium", "admin": "high"},
    "data": {"read": "low", "write": "medium", "admin": "high"},
    "chat": {"read": "medium", "write": "medium", "admin": "high"},
    "mail": {"read": "medium", "write": "high", "admin": "critical"},
    "files": {"read": "medium", "write": "high", "admin": "critical"},
    "code": {"read": "medium", "write": "high", "admin": "critical"},
    "directory": {"read": "medium", "write": "high", "admin": "critical"},
    "cloud": {"read": "medium", "write": "high", "admin": "critical"},
    "full_access": {"read": "critical", "write": "critical", "admin": "critical"},
}

_GOOGLE = "https://www.googleapis.com/auth/"
# (full match on the lower-cased scope, category, access, risk or None for the matrix)
_EXACT: tuple[tuple[str, Category, Access, RiskLevel | None], ...] = (
    (
        r"\*|\.default|full|full_access|fullaccess|admin|root|superuser",
        "full_access",
        "admin",
        None,
    ),
    (
        r"openid|userinfo\.(email|profile)|email|profile|read:profile|identity\.basic",
        "profile",
        "read",
        None,
    ),
    (r"offline_access|refresh_token", "offline", "read", None),
    (r"user\.read|read:user|user:email", "profile", "read", None),
    # Google (the https://www.googleapis.com/auth/ prefix is removed first)
    (r"https://mail\.google\.com/?", "mail", "admin", None),
    (r"gmail\.(readonly|metadata)", "mail", "read", None),
    (r"gmail\.(send|compose|modify|insert|labels|settings\.basic)", "mail", "write", None),
    (r"drive\.(readonly|metadata\.readonly|photos\.readonly)", "files", "read", None),
    (r"drive\.(file|appdata)", "files", "write", "medium"),
    (r"drive(\.metadata|\.scripts)?", "files", "write", None),
    (r"admin\.directory\..*\.readonly", "directory", "read", None),
    (r"admin\.directory\..*", "directory", "write", None),
    (r"calendar(\.events)?\.readonly", "calendar", "read", None),
    (r"calendar(\.events)?", "calendar", "write", None),
    (r"cloud-platform\.read-only", "cloud", "read", None),
    (r"cloud-platform", "cloud", "admin", None),
    # Microsoft Graph: the ones that are worse than their words suggest
    (r"directory\.readwrite\.all", "directory", "admin", None),
    (r"application\.readwrite\.(all|ownedby)", "cloud", "admin", None),
    (r"rolemanagement\.readwrite\.directory", "directory", "admin", None),
    (r"sites\.fullcontrol\.all", "files", "admin", None),
    # GitHub and Salesforce names with no verb in them
    (r"repo|workflow", "code", "write", None),
    (r"api", "data", "write", None),
)
_COMPILED = tuple((re.compile(p), c, a, r) for p, c, a, r in _EXACT)

_ADMIN_WORDS = {"admin", "manage", "owner", "delete", "fullcontrol", "root"}
_WRITE_WORDS = {
    "write", "readwrite", "modify", "send", "create", "update", "insert", "edit", "compose",
    "post", "push", "publish", "upload", "rw",
}  # fmt: skip
_READ_WORDS = {"read", "readonly", "get", "list", "view", "readbasic", "metadata", "search", "ro"}
_FULL_WORDS = {"full", "access", "admin", "root", "owner", "superuser", "fullaccess", "all"}
_SUBJECTS: tuple[tuple[Category, frozenset[str]], ...] = (
    ("mail", frozenset({"mail", "gmail", "mailbox", "smtp", "imap", "outlook"})),
    ("files", frozenset({"files", "file", "drive", "onedrive", "sharepoint", "sites", "site",
                         "documents", "document", "storage", "folders", "dropbox"})),
    ("calendar", frozenset({"calendar", "calendars", "events"})),
    ("chat", frozenset({"chat", "channels", "channel", "im", "mpim", "messages", "message",
                        "conversations", "team", "teams"})),
    ("code", frozenset({"repo", "repos", "repository", "workflow", "workflows", "packages",
                        "package", "code", "gist", "gists", "commit", "contents"})),
    ("directory", frozenset({"user", "users", "directory", "group", "groups", "org", "orgs",
                             "organization", "members", "member", "roles", "role", "people"})),
    ("cloud", frozenset({"cloud", "compute", "azure", "aws", "application", "applications",
                         "ec2", "iam"})),
    ("profile", frozenset({"profile", "openid", "email", "userinfo", "identity", "basic"})),
)  # fmt: skip

_VERB = {"read": "Read", "write": "Read and change", "admin": "Full control of"}
_NOUN = {
    "profile": "basic profile details",
    "calendar": "calendars",
    "data": "data",
    "chat": "messages and channels",
    "mail": "mail",
    "files": "files",
    "code": "source code",
    "directory": "users and groups",
    "cloud": "cloud resources",
}


@dataclass(frozen=True)
class NormalizedScope:
    raw: str
    category: Category
    access: Access | None
    risk: RiskLevel


def _words(text: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return [w for w in re.split(r"[^a-z0-9]+", spaced.lower()) if w]


def _risk(category: Category, access: Access) -> RiskLevel:
    return _MATRIX[category][access]


def normalize_scope(raw: str) -> NormalizedScope:
    """What one scope name means, in common terms. Case and surrounding blanks do not matter."""
    unknown = NormalizedScope(raw, "other", None, "unknown")
    text = raw.strip()
    if not text:
        return unknown
    lowered = text.lower()
    if lowered.startswith(_GOOGLE):
        lowered = lowered[len(_GOOGLE) :]
    for pattern, known_category, known_access, known_risk in _COMPILED:
        if pattern.fullmatch(lowered):
            return NormalizedScope(
                raw, known_category, known_access, known_risk or _risk(known_category, known_access)
            )

    words = _words(text if not text.lower().startswith(_GOOGLE) else text[len(_GOOGLE) :])
    if not words:
        return unknown
    word_set = set(words)
    if word_set <= _FULL_WORDS and word_set - {"all"}:
        return NormalizedScope(raw, "full_access", "admin", "critical")
    access: Access | None
    if word_set & _ADMIN_WORDS or {"full", "control"} <= word_set:
        access = "admin"
    elif word_set & _WRITE_WORDS:
        access = "write"
    elif word_set & _READ_WORDS:
        access = "read"
    else:
        access = None
    category: Category | None = next((c for c, names in _SUBJECTS if word_set & names), None)
    if category is None:
        if access is None:
            return unknown
        category = "data"
    if access is None:
        if category != "profile":
            return unknown  # a subject with no verb: we do not guess how much it allows
        access = "read"
    return NormalizedScope(raw, category, access, _risk(category, access))


def normalize_scopes(raws: Iterable[str]) -> list[NormalizedScope]:
    return [normalize_scope(raw) for raw in raws]


def highest_risk(scopes: Iterable[NormalizedScope]) -> RiskLevel:
    """The worst risk among the scopes we recognise. Scopes we do not recognise neither raise it
    nor lower it; with none recognised (or none at all) the answer is unknown, not low."""
    return max((s.risk for s in scopes), key=RISK_ORDER.index, default="unknown")


def is_org_wide(scope: NormalizedScope) -> bool:
    """Does this scope reach everyone's data, not only that of the person who approved it? True
    for Microsoft's `.All` scopes, directory administration (Google, GitHub organizations) and
    full access. A heuristic from the name, so it is shown with the scope's own name."""
    if scope.access is None:
        return False
    if scope.category == "full_access":
        return True
    lowered = scope.raw.strip().lower()
    return (
        ".all" in lowered
        or lowered in {"admin:org", "read:org", "write:org"}
        or lowered.removeprefix(_GOOGLE).startswith("admin.directory")
    )


def describe(scope: NormalizedScope) -> str:
    """The scope in plain words."""
    if scope.category == "full_access":
        return "Full access to everything the app's account can reach"
    if scope.category == "offline":
        return "Stays signed in when the user is away (a long-lived token)"
    if scope.access is None:
        return "This scope is not recognised, so its risk is unknown (not low)"
    return f"{_VERB[scope.access]} {_NOUN[scope.category]}"
