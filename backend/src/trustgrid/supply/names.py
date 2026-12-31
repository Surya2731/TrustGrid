"""Package names and requirement text, as pip and npm write them (TRM-07). Pure code."""

import re
from urllib.parse import urlsplit

from trustgrid.supply.versions import ANY, Ecosystem, Span, spans_of

# Where pip and npm get packages from unless somebody tells them otherwise.
PUBLIC_REGISTRIES = frozenset(
    {
        "registry.npmjs.org", "registry.npmjs.com", "registry.yarnpkg.com",
        "pypi.org", "files.pythonhosted.org", "pypi.python.org",
    }
)  # fmt: skip
MAX_NAME = 214  # npm's own limit
MAX_REQUIREMENT = 255
_PIP_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", re.ASCII)
_NPM_NAME = re.compile(r"(?:@[A-Za-z0-9~!'()*._-]+/)?[A-Za-z0-9~!'()*._-]+", re.ASCII)
_HOST = re.compile(r"[a-z0-9.:_-]{1,253}", re.ASCII)
_PIP_REQUIREMENT = re.compile(
    r"(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(?P<spec>.*)",
    re.ASCII | re.DOTALL,
)


def pip_name(name: str) -> str:
    """PEP 503: Flask_SQLAlchemy, flask.sqlalchemy and flask-sqlalchemy are one package."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def valid_name(ecosystem: Ecosystem, name: str) -> bool:
    pattern = _PIP_NAME if ecosystem == "pypi" else _NPM_NAME
    return len(name) <= MAX_NAME and pattern.fullmatch(name) is not None


def canonical(ecosystem: Ecosystem, name: str) -> str:
    return pip_name(name) if ecosystem == "pypi" else name.strip()


def clean(text: str, limit: int = MAX_REQUIREMENT) -> str:
    """Safe to store and show: no control or direction-override characters, no half characters."""
    kept = "".join(c if c.isprintable() else " " for c in text[: limit * 4])
    return " ".join(kept.split())[:limit]


def split_requirement(text: str) -> tuple[str, str] | None:
    """`requests[socks]>=2; python_version<"4"` as (requests, >=2)."""
    found = _PIP_REQUIREMENT.fullmatch(text.split(";", 1)[0].strip())
    return None if found is None else (found["name"], found["spec"].strip())


def npm_alias(spec: str) -> tuple[str, str] | None:
    """`npm:real-name@^1` as (real-name, ^1); None when it is not an alias."""
    if not spec.startswith("npm:"):
        return None
    body = spec[4:]
    at = body.rfind("@")
    return (body, "*") if at <= 0 else (body[:at], body[at + 1 :])


def host_of(address: object) -> str | None:
    """Only the host of a web address: the rest can hold a password or a token."""
    if not isinstance(address, str) or "://" not in address or len(address) > 4000:
        return None
    try:
        host = urlsplit(address.strip()).hostname
    except ValueError:
        return None
    return host if host and _HOST.fullmatch(host) else None


def allowed_versions(ecosystem: Ecosystem, requirement: str) -> list[Span]:
    """What an unpinned requirement could end up as. When it cannot be read: anything."""
    if len(requirement) >= MAX_REQUIREMENT:  # it was cut off, so part of it is missing
        return [ANY]
    if ecosystem == "pypi":
        parts = split_requirement(requirement)
        spec = parts[1] if parts else None
    else:
        alias = npm_alias(requirement)
        spec = alias[1] if alias else requirement
    spans = None if spec is None else spans_of(ecosystem, spec)
    return [ANY] if spans is None else spans
