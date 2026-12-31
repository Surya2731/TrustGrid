"""One name for one account, program or host, however a log writes it (TEL-05). Pure code.

A proxy writes `ann`, Windows `CORP\\ann` and the identity provider `ann@corp.example`. A sequence
that ties their events together groups on `account`, which is `ann` for all three. The domain is
lost in that, so ann@corp.example and ann@partner.example are one account to such a rule; a
reference list compares the domains as well (see `same_account`).

Accounts that every host has, such as NT AUTHORITY\\SYSTEM, are nobody's: they give no account. An
address is not an account either (a proxy without sign-in names the client's address).
"""

import ipaddress
import re
from functools import lru_cache
from urllib.parse import urlsplit

MAX_NAME = 255
# Windows accounts that are the same on every host, by name, SID or domain.
_NOBODY = frozenset(
    {
        "system", "localsystem", "local system", "local service", "network service", "localservice",
        "networkservice", "anonymous logon", "iusr", "nobody", "daemon", "www-data", "unknown", "-",
        "n/a", "null", "none", "s-1-5-7", "s-1-5-18", "s-1-5-19", "s-1-5-20", "s-1-0-0",
    }
)  # fmt: skip
_HOST_DOMAINS = frozenset(
    {"nt authority", "nt service", "window manager", "font driver host", "iis apppool", "builtin"}
)


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


@lru_cache(maxsize=8192)  # the same few thousand logins come back all the time
def split_login(text: str) -> tuple[str, str] | None:
    """(name, domain) in lower case; the domain is empty when the login has none. None: nobody."""
    login = text.strip().lower()[:MAX_NAME]
    domain = ""
    if login.startswith("arn:"):  # .../user/ann, or .../assumed-role/Role/ann@corp.example
        login = login.rsplit("/", 1)[-1] if "/" in login else login.rsplit(":", 1)[-1]
    if "\\" in login:
        domain, _, login = login.rpartition("\\")
        if domain in _HOST_DOMAINS:
            return None
    if "@" in login:
        login, _, domain = login.partition("@")
    if not login or login in _NOBODY or any(c.isspace() for c in login) or _is_address(login):
        return None  # with a blank in it, it is a display name
    return login, domain


@lru_cache(maxsize=8192)
def account_of(actor_id: str, actor_name: str) -> str | None:
    """The actor's login without its domain."""
    if actor_id.startswith("arn:aws:sts:"):  # the name is that of the role, which many assume
        actor_name = actor_id
    if actor_name.strip().lower() in _NOBODY:
        return None
    named = split_login(actor_name)
    if named is None and "\\" not in actor_name:  # a display name: the id may be a login
        named = split_login(actor_id)
    return None if named is None else named[0]


def _company(actor_id: str, actor_name: str) -> str | None:
    for login in (actor_id, actor_name) if actor_id.startswith("arn:") else (actor_name, actor_id):
        named = split_login(login)
        if named is not None and named[1]:
            return named[1]
        if login.startswith("arn:"):
            return login.split(":")[4] if login.count(":") >= 5 else login
    return None


@lru_cache(maxsize=8192)
def account_realm(actor_id: str, actor_name: str) -> str:
    """What tells two people with one account name apart: the domain, the number of a cloud account,
    and the id itself where there is neither. `same_value` compares two of them."""
    return _company(actor_id, actor_name) or actor_id.strip().lower()


@lru_cache(maxsize=8192)
def person_of(actor_id: str, actor_name: str) -> str | None:
    """The account with its company, for an alert that is about one of several people with that
    account name: `ann@corp.example`, or `ann@corp` for CORP\\ann. Only `ann` where the log names no
    company."""
    account, company = account_of(actor_id, actor_name), _company(actor_id, actor_name)
    return account if account is None or not company else f"{account}@{company}"


_ROLE_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
_ADMIN_WORD = re.compile(r"\w*admins?|administra[td](?:or|eur)\w*|root")
_NOT = frozenset({"non", "not", "no", "without"})
_OWNERS = frozenset({"owner", "owners"})
# An owner of one of these owns everything in it. A product owner or a data owner is a job.
_OWNED = frozenset(
    {
        "account", "org", "organization", "organisation", "tenant", "workspace", "company",
        "subscription", "project", "team", "role", "roles", "super", "global", "primary", "co",
        "domain", "site", "db", "enterprise",
    }
)  # fmt: skip


@lru_cache(maxsize=8192)
def role_is_admin(role: str) -> str:
    """`true` when one of the roles in the text gives administrator rights, by its words: `Super
    Administrator`, `OrgAdmin` and `Account Owner`, but not `Report viewer (non-admin)`,
    `Administrative Assistant` or `Product Owner`."""
    for one in re.split(r"[,;|\n]", role[:2048]):
        words = [w.lower() for w in _ROLE_WORD.findall(one)]
        for n, word in enumerate(words):
            if _ADMIN_WORD.fullmatch(word):
                denied = word == "nonadmin" or not _NOT.isdisjoint(words[max(n - 2, 0) : n])
                if not denied and words[n + 1 : n + 2] != ["assistant"]:
                    return "true"
            elif word in _OWNERS and (len(words) == 1 or (n and words[n - 1] in _OWNED)):
                return "true"
    return "false"


def on_host(actor_id: str, device: str | None) -> str:
    """The id of the actor, with the host when every host has such an account: the SYSTEM of one
    server is not that of another."""
    text = actor_id.strip().lower()
    local = text in _NOBODY or text.partition("\\")[0] in _HOST_DOMAINS
    return f"{actor_id} on {device}" if local and device else actor_id


def target_account(target_id: str | None) -> str | None:
    found = split_login(target_id) if target_id else None
    return None if found is None else found[0]


def same_account(one: str, other: str) -> bool:
    """Whether two logins can be the same account. With a domain on both sides these must agree;
    CORP and corp.example are not comparable, so they count as the same."""
    a, b = split_login(one), split_login(other)
    if a is None or b is None or a[0] != b[0]:
        return False
    comparable = ("." in a[1]) == ("." in b[1])
    return not a[1] or not b[1] or not comparable or a[1] == b[1]


@lru_cache(maxsize=8192)
def host_of(text: str) -> str | None:
    """The host in a URL, in `host:port` or as it is; lower case, no final dot."""
    value = text.strip().lower()
    try:
        host = urlsplit(value if "://" in value else f"//{value}").hostname
    except ValueError:
        return None
    return (host or "").rstrip(".") or None


@lru_cache(maxsize=8192)
def url_path(address: str) -> str:
    """The address without what follows the name of the page or file: `?v=81`, `#top`."""
    return address.split("?", 1)[0].split("#", 1)[0].rstrip("/ ")


@lru_cache(maxsize=8192)
def short_host(device: str) -> str | None:
    """WS-ANN for ws-ann.corp.example, in lower case; None when the name has no domain. An address
    has dots and no domain."""
    text = device.lower()
    return text.split(".", 1)[0] if "." in text and not _is_address(text) else None


def same_value(field: str, one: str, other: str) -> bool | None:
    """Whether two values of a field are the same thing; None when they cannot be compared. A
    device may be written with or without its domain, a country as a code or as a name. CORP is
    corp.example, but a Windows domain with another name than the start of the mail domain counts
    as another one; two mail domains are compared as a whole."""
    if field == "device_id":
        a, b = one.lower(), other.lower()
        return a == b or short_host(a) == b or short_host(b) == a
    if field == "account.realm" and ("." in one) != ("." in other):
        return one.split(".", 1)[0] == other.split(".", 1)[0]
    if field == "geo.country":
        a, b = one.casefold(), other.casefold()
        return a == b if (len(a) == 2) == (len(b) == 2) else None
    return one == other


@lru_cache(maxsize=8192)
def scopes(text: str) -> str:
    """What an app was given access to, one blank between two. An address is followed by its last
    part, which is the name of the scope: https://graph.microsoft.com/Mail.Read is Mail.Read.
    Google's are addresses as a whole, so their last part (`drive`) says nothing by itself."""
    found: list[str] = []
    for scope in text.replace(",", " ").split():
        found.append(scope)
        name = scope.rstrip("/").rsplit("/", 1)[-1]
        if "://" in scope and name and "googleapis.com/" not in scope.lower():
            found.append(name)
    return " ".join(found)


def file_name(path: str) -> str:
    """The last part of a Windows, Mac or Linux path, in lower case."""
    text = path.strip().strip('"').replace("\\", "/").rstrip("/. ")
    return text.rsplit("/", 1)[-1].lower()


# What people keep and an extortionist takes. Source code is left out: a build puts an ending of
# its own after thousands of such names.
_DOCUMENTS = frozenset(
    {
        "doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "odt", "ods", "odp",
        "rtf", "pdf", "txt", "csv", "msg", "eml", "pst", "ost", "vsd", "vsdx", "one", "pages",
        "numbers", "key", "jpg", "jpeg", "png", "tif", "tiff", "heic", "raw", "arw", "cr2", "nef",
        "psd", "ai", "dwg", "dxf", "mp3", "mp4", "mov", "avi", "wav", "zip", "7z", "rar", "bak",
        "sql", "db", "sqlite", "mdb", "accdb", "mdf", "ldf", "ndf", "dbf", "qbw", "vmdk", "vmx",
        "vhd", "vhdx", "vdi", "ova", "vbk", "vib",
    }
)  # fmt: skip
# What honest programs put after the name of a document.
_AFTER_A_DOCUMENT = frozenset(
    {
        "tmp", "temp", "bak", "old", "orig", "copy", "backup", "save", "new", "swp", "lock", "part",
        "partial", "filepart", "download", "crdownload", "opdownload", "icloud", "lnk", "url",
        "gz", "bz2", "xz", "zst", "lz4", "lzma", "br", "z", "tar", "tgz", "iso", "cab", "deduped",
        "gpg", "pgp", "asc", "age", "sig", "p7s", "p7m", "md5", "sha1", "sha256", "sha512", "par2",
        "torrent", "json", "xml", "yaml", "yml", "html", "htm", "md", "log", "xmp", "thm", "aae",
        "webp", "avif", "gif", "svg", "ini", "cfg", "meta", "metadata", "index", "idx", "manifest",
        "license", "properties", "vtt", "srt", "ocr",
        # A job that marks what it has done with a file, or writes it in another form.
        "processed", "processing", "done", "imported", "archived", "archive", "sent", "error",
        "errors", "failed", "ok", "ready", "indexed", "exported", "uploaded", "converted",
        "complete", "completed", "finished", "skipped", "rejected", "invalid", "duplicate",
        "pending", "queued", "read", "validated", "loaded", "ack", "trigger", "parquet", "avro",
        "orc", "arrow", "feather", "ndjson", "jsonl", "geojson", "text", "preview", "thumb",
    }
)  # fmt: skip
# Endings that are only used for this, so the name in front of them does not matter.
_ENCRYPTED = frozenset(
    {
        "locked", "encrypted", "crypted", "crypt", "cryptolocker", "wncry", "wncryt", "wcry",
        "locky", "lockbit", "akira", "ryuk", "ryk", "phobos", "makop", "babyk", "babuk", "basta",
        "rhysida", "medusalocker",
    }
)  # fmt: skip
_OFFICE_AT_WORK = tuple(f"{d}~" for d in sorted(_DOCUMENTS))  # report.docx~RF1a2b.tmp
MAX_ENDING = 40


@lru_cache(maxsize=8192)  # each file is asked about by several rules
def odd_ending(path: str) -> str | None:
    """The ending of a file that honest programs do not write: an unknown one after that of a
    document (`plan.docx.k3x9q`), or one that is only used for encrypted files. In lower case."""
    first, *endings = file_name(path).split(".")
    if not endings or path.endswith((".", " ", "/", "\\")):
        return None
    last = endings[-1].strip()
    if not last or not last.isprintable() or len(last) > MAX_ENDING or not (first or endings[:-1]):
        return None
    if last in _ENCRYPTED:
        return last
    if last.isdigit() or last in _DOCUMENTS or last in _AFTER_A_DOCUMENT:
        return None
    if last.startswith(_OFFICE_AT_WORK):
        return None
    return last if any(e in _DOCUMENTS for e in endings[:-1]) else None


_BRACKETS = re.compile(r"\.(id)?[\[({][^\[\](){}]{4,}[\])}]")
_COUNTED = re.compile(r"[a-z]{1,8}\d{1,3}")  # part01, v2, sha256, bak2
_DATED = re.compile(r"\d{6,8}[t_-]?\d*z?")
_RUNS = re.compile(r"[a-z]+|\d+")


def looks_made_up(path: str, ending: str) -> bool:
    """Whether an odd ending is one that no honest job would choose: it says that the file is
    encrypted, there is a mail address or an id in brackets in the name, or it is letters and
    digits at random. `verarbeitet`, `part01`, `c2pa` and a date are not. Letters alone never are:
    `rechtsgueltig` has five consonants in a row too."""
    if ending in _ENCRYPTED or ending == "enc" or _BRACKETS.search(path):
        return True
    if _COUNTED.fullmatch(ending) or _DATED.fullmatch(ending):
        return False
    changes = len(_RUNS.findall(ending))  # between letters and digits: k3x9q has five parts
    return changes >= 5 or (changes == 4 and len(ending) >= 6)


def odd_ending_by(
    device: str | None, image: str | None, path: str | None, *, made_up: bool = True
) -> str | None:
    """Host, program and odd ending in one, to count what one program does on one host. Only made-up
    endings, or only the others, which an honest job may use as well."""
    ending = odd_ending(path) if path and device else None
    if ending is None or looks_made_up(path or "", ending) != made_up:
        return None
    program = file_name(image) if image else ""
    return f"{device} {program or 'unknown program'} .{ending}"


def document_kind(path: str | None) -> str | None:
    """The kind of document an odd ending was put after: `docx` for plan.docx.k3x9q."""
    if not path or odd_ending(path) is None:
        return None
    return next((e for e in reversed(file_name(path).split(".")[1:-1]) if e in _DOCUMENTS), None)


_INTERNAL = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "0.0.0.0/8",
        "fc00::/7", "fe80::/10", "ff00::/8", "::1/128", "::/128",
    )
)  # fmt: skip


@lru_cache(maxsize=8192)
def address_kind(text: str) -> str | None:
    """`internal` or `external`; None when it is not an address. The ranges are spelled out: what
    Python calls private includes the documentation ranges that synthetic data uses."""
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return "internal" if any(address in net for net in _INTERNAL) else "external"


def tool_key(name: str) -> str | None:
    """The catalog's key for a remote-access tool, from that key or from the product's name."""
    from trustgrid.exposure.remote_catalog import TOOLS, find_by_product

    if any(tool.key == name for tool in TOOLS):
        return name
    found = find_by_product(name)
    return None if found is None else found.key


@lru_cache(maxsize=8192)
def remote_tool(action: str, image: str | None, target_id: str | None) -> str | None:
    """The remote-access tool that was installed or is running, by its key in the catalog.
    A program is known by its file name only, so one that was renamed is missed."""
    # Loaded when first asked for: most rules never do, and the catalog is another module's.
    from trustgrid.exposure.remote_catalog import find_by_image, find_by_product

    if action == "software_installed":
        found = find_by_product(target_id) if target_id else None
    else:
        found = find_by_image(image) if image else None
    return None if found is None else found.key
