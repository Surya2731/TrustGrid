"""Demo applications with their dependency lists (TRM-06 to TRM-08).

The lists are written out as real files (requirements.txt, package-lock.json, an SBOM) and read by
the real parsers, so the demo shows exactly what a sent-in file would. Between them they hold a
flaw three levels down, a release with malware in it, packages nobody pinned, an application with
nothing wrong and one that nobody owns. Every npm list is a complete lockfile, so an npm package
that is not used gives a clear "no"; the requirements.txt files are not complete, so a pip package
that is not found stays unknown. The applications are invented; the packages, versions and
advisories are public ones.
"""

import json
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.supply.parsers import parse_manifest
from trustgrid.supply.service import store_manifest

_Tree = dict[str, tuple[str, dict[str, str]]]  # name -> (version, what it needs)


def _lockfile(
    name: str,
    wants: dict[str, str],
    tree: _Tree,
    dev: dict[str, str] | None = None,
    *,
    scripts: tuple[str, ...] = (),
    hosts: dict[str, str] | None = None,
) -> str:
    """A package-lock.json as npm 7 and later writes it. `scripts`: packages that run a script on
    install; `hosts`: packages that do not come from the public registry."""
    dev = dev or {}
    needed, waiting = set(), list(wants)
    while waiting:  # whatever production needs is not a development package
        package = waiting.pop()
        if package not in needed:
            needed.add(package)
            waiting.extend(tree[package][1])
    root: dict[str, Any] = {"name": name, "version": "1.0.0", "dependencies": wants}
    if dev:
        root["devDependencies"] = dev
    packages: dict[str, Any] = {"": root}
    for package, (version, needs) in sorted(tree.items()):
        entry: dict[str, Any] = {
            "version": version,
            "resolved": f"https://{(hosts or {}).get(package, 'registry.npmjs.org')}/{package}/-/"
            f"{package.rsplit('/', 1)[-1]}-{version}.tgz",
        }
        if package in scripts:
            entry["hasInstallScript"] = True
        if package not in needed:
            entry["dev"] = True
        if needs:
            entry["dependencies"] = needs
        packages[f"node_modules/{package}"] = entry
    return json.dumps(
        {"name": name, "lockfileVersion": 3, "requires": True, "packages": packages}, indent=2
    )


def _sbom(name: str, needs: dict[str, list[str]]) -> str:
    """A CycloneDX SBOM. `needs`: package URL -> the package URLs it needs; "" is the top."""
    urls = sorted({u for u in needs if u} | {u for found in needs.values() for u in found})

    def component(url: str) -> dict[str, str]:
        title, _, version = url.rsplit("/", 1)[1].partition("@")
        return {
            "type": "library", "bom-ref": url, "name": title, "version": version, "purl": url,
        }  # fmt: skip

    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {"component": {"type": "application", "bom-ref": "app", "name": name}},
            "components": [component(u) for u in urls],
            "dependencies": [{"ref": r or "app", "dependsOn": found} for r, found in needs.items()],
        },
        indent=2,
    )


# express needs body-parser, body-parser needs qs: the flaw in qs is three levels down.
_PORTAL = _lockfile(
    "customer-portal",
    {"express": "^4.17.0", "helmet": "^7.1.0", "axios": "^1.7.0"},
    {
        "express": ("4.17.1", {"body-parser": "1.19.0", "cookie": "0.4.0", "debug": "2.6.9"}),
        "body-parser": ("1.19.0", {"bytes": "3.1.0", "debug": "2.6.9", "qs": "6.7.0"}),
        "bytes": ("3.1.0", {}),
        "qs": ("6.7.0", {}),
        "cookie": ("0.4.0", {}),
        "debug": ("2.6.9", {"ms": "2.0.0"}),
        "ms": ("2.0.0", {}),
        "helmet": ("7.1.0", {}),
        "axios": ("1.7.9", {"follow-redirects": "^1.15.6"}),
        "follow-redirects": ("1.15.9", {}),
        "eslint": ("8.57.1", {"minimist": "^1.2.0"}),
        "minimist": ("1.2.5", {}),
    },
    dev={"eslint": "^8.57.0"},
)
_PORTAL_BEFORE = _lockfile(  # the list before the newest one: what changed since can be seen
    "customer-portal",
    {"express": "^4.17.0"},
    {
        "express": ("4.17.1", {"body-parser": "1.19.0", "cookie": "0.4.0", "debug": "2.6.8"}),
        "body-parser": ("1.19.0", {"bytes": "3.1.0", "debug": "2.6.8", "qs": "6.7.0"}),
        "bytes": ("3.1.0", {}),
        "qs": ("6.7.0", {}),
        "cookie": ("0.4.0", {}),
        "debug": ("2.6.8", {"ms": "2.0.0"}),
        "ms": ("2.0.0", {}),
        "eslint": ("8.57.1", {"minimist": "^1.2.0"}),
        "minimist": ("1.2.5", {}),
    },
    dev={"eslint": "^8.57.0"},
)
# Somebody typed "loadash". The invented package behind that name comes from an unknown place and
# runs a script. The company's own kit comes from its own registry, which is approved.
_KIT = {"@corp-demo/ui-kit": "packages.corp.example"}
_RETURNS_BEFORE = _lockfile(
    "returns-app",
    {"@corp-demo/ui-kit": "^2.0.0", "esbuild": "^0.25.0"},
    {"@corp-demo/ui-kit": ("2.0.3", {}), "esbuild": ("0.25.4", {})},
    scripts=("esbuild",),
    hosts=_KIT,
)
_RETURNS = _lockfile(
    "returns-app",
    {"@corp-demo/ui-kit": "^2.0.0", "esbuild": "^0.25.0", "loadash": "^4.17.0"},
    {
        "@corp-demo/ui-kit": ("2.0.3", {}),
        "esbuild": ("0.25.12", {}),
        "loadash": ("4.17.9", {}),
    },
    scripts=("esbuild", "loadash"),
    hosts={**_KIT, "loadash": "npm-mirror.example.net"},
)
# ua-parser-js 0.7.29 was published by somebody who had taken over its author's account (2021).
_KIOSK = _lockfile(
    "store-kiosk",
    {"react": "^18.2.0", "fbjs": "^3.0.0", "ws": "^8.13.0"},
    {
        "react": ("18.2.0", {"loose-envify": "^1.1.0"}),
        "loose-envify": ("1.4.0", {"js-tokens": "^4.0.0"}),
        "js-tokens": ("4.0.0", {}),
        "fbjs": ("3.0.0", {"ua-parser-js": "^0.7.18", "loose-envify": "^1.0.0"}),
        "ua-parser-js": ("0.7.29", {}),
        "ws": ("8.13.0", {}),
    },
)
_PAYMENTS = """\
# Payments API, frozen by the build
aiohttp==3.9.1
cryptography==41.0.5
jinja2==3.1.4
PyYAML==5.3.1
requests==2.28.1
urllib3==1.26.15
certifi==2024.8.30
"""
_REPORTS = """\
# Nightly reports: versions were never pinned
requests>=2
pandas>=2.0,<3
Pillow
SQLAlchemy~=2.0.30
python-dateutil==2.9.0.post0
-r base.txt
"""
_LEDGER = _sbom(
    "ledger-service",
    {
        "": ["pkg:pypi/fastapi@0.115.6", "pkg:pypi/httpx@0.28.1"],
        "pkg:pypi/fastapi@0.115.6": ["pkg:pypi/starlette@0.41.3", "pkg:pypi/pydantic@2.10.4"],
        "pkg:pypi/starlette@0.41.3": ["pkg:pypi/anyio@4.7.0"],
        "pkg:pypi/httpx@0.28.1": ["pkg:pypi/anyio@4.7.0", "pkg:pypi/idna@3.10"],
        "pkg:pypi/anyio@4.7.0": ["pkg:pypi/idna@3.10"],
        "pkg:pypi/pydantic@2.10.4": [],
        "pkg:pypi/idna@3.10": [],
    },
)
_CAMPAIGN = _lockfile(
    "campaign-site",
    {"lodash": "4.17.20", "json5": "^2.2.0", "vue": "^3.4.0"},
    {"lodash": ("4.17.20", {}), "json5": ("2.2.0", {}), "vue": ("3.4.38", {})},
)
_SHOP = _lockfile(
    "online-shop",
    {"micromatch": "^4.0.4", "semver": "^7.3.0"},
    {
        "micromatch": ("4.0.5", {"braces": "^3.0.2", "picomatch": "^2.3.1"}),
        "braces": ("3.0.2", {"fill-range": "^7.0.1"}),
        "fill-range": ("7.0.1", {"to-regex-range": "^5.0.1"}),
        "to-regex-range": ("5.0.1", {}),
        "picomatch": ("2.3.1", {}),
        "semver": ("7.6.3", {}),
    },
)
_SYNC = """\
gunicorn==21.2.0
Werkzeug==3.0.6
requests>=2.32,<3
"""

# application, file, its text, owner, days since it was sent in
_App = tuple[str, str, str, str | None, int]
_MAIN: tuple[_App, ...] = (
    ("Customer portal", "package-lock.json", _PORTAL, "web-team@example.test", 1),
    ("Payments API", "requirements.txt", _PAYMENTS, "payments-team@example.test", 2),
    ("Store kiosk", "package-lock.json", _KIOSK, "retail-it@example.test", 9),
    ("Nightly reports", "requirements.txt", _REPORTS, "data-team@example.test", 34),
    ("Ledger service", "bom.json", _LEDGER, "payments-team@example.test", 3),
    ("Campaign site", "package-lock.json", _CAMPAIGN, None, 120),
    ("Returns app", "package-lock.json", _RETURNS, "web-team@example.test", 1),
)
_SMALL: tuple[_App, ...] = (
    ("Online shop", "package-lock.json", _SHOP, "it@example.test", 5),
    ("Order sync", "requirements.txt", _SYNC, None, 40),
    ("Returns app", "package-lock.json", _RETURNS, "it@example.test", 2),
)
_BEFORE = {"Customer portal": _PORTAL_BEFORE, "Returns app": _RETURNS_BEFORE}  # a month earlier


def load_demo_supply(session: Session, now: datetime, *, big: bool) -> None:
    """For the session's organization. `big`: the main estate. The caller commits."""
    apps = _MAIN if big else _SMALL
    earlier = [(n, f, _BEFORE[n], o, d + 30) for n, f, _, o, d in apps if n in _BEFORE]
    for name, filename, text, owner, days in (*earlier, *apps):
        store_manifest(
            session,
            parse_manifest(text.encode(), filename),
            name=name,
            filename=filename,
            owner=owner,
            now=now - timedelta(days=days),
            synthetic=True,
        )
