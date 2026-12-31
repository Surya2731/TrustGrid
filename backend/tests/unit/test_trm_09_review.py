"""TRM-09: install scripts, registries, lookalikes and what is new since the last list."""

import json
from pathlib import Path
from typing import Any

import pytest

from trustgrid.supply.changes import Change, changes_between
from trustgrid.supply.lookalike import _names, distance, known_names, lookalike_of, nearest
from trustgrid.supply.model import Manifest, Package
from trustgrid.supply.parsers import parse_manifest


def js(document: object, name: str = "package-lock.json") -> Manifest:
    return parse_manifest(json.dumps(document).encode(), name)


def lock(**packages: str | dict[str, Any]) -> Manifest:
    entries: dict[str, Any] = {"": {"dependencies": dict.fromkeys(packages, "*")}}
    for name, entry in packages.items():
        entries[f"node_modules/{name}"] = entry if isinstance(entry, dict) else {"version": entry}
    return js({"lockfileVersion": 3, "packages": entries})


def by_name(manifest: Manifest) -> dict[str, Package]:
    return {p.name: p for p in manifest.packages}


# Install scripts --------------------------------------------------------------------------------
@pytest.mark.parametrize("script", ["preinstall", "install", "postinstall"])
def test_trm_09_t01_install_script_in_package_json_is_detected(script: str) -> None:
    found = js({"name": "web", "scripts": {script: "node x.js"}, "dependencies": {"a": "1.0.0"}},
               "package.json")  # fmt: skip
    assert found.own is not None
    assert (found.own.name, found.own.install_script, found.own.depth) == ("web", True, 0)
    assert list(by_name(found)) == ["a"]  # the application is not one of its own packages


@pytest.mark.parametrize(
    "scripts",
    [
        {"test": "x", "prepare": "husky"},
        {"postinstall": ""},
        {"postinstall": 5},
        "postinstall",
        None,
    ],
)
def test_trm_09_other_scripts_are_not_install_scripts(scripts: object) -> None:
    found = js({"name": "web", "scripts": scripts, "dependencies": {"a": "1.0.0"}}, "package.json")
    assert found.own is None


def test_trm_09_a_package_json_with_only_a_script_is_stored() -> None:
    found = js({"scripts": {"postinstall": "node x.js"}}, "package.json")
    assert found.packages == []
    assert found.own is not None
    assert found.own.name == "(this application)"


@pytest.mark.parametrize("version", [2, 3])
def test_trm_09_t01_install_scripts_in_a_lockfile_are_detected(version: int) -> None:
    found = js(
        {
            "lockfileVersion": version,
            "packages": {
                "": {"name": "web", "hasInstallScript": True, "dependencies": {"a": "1", "b": "1"}},
                "node_modules/a": {"version": "1.0.0", "hasInstallScript": True},
                "node_modules/b": {"version": "1.0.0", "hasInstallScript": "yes"},
            },
        }
    )
    assert {n: p.install_script for n, p in by_name(found).items()} == {"a": True, "b": False}
    assert found.own is not None
    assert found.own.name == "web"


# Where a package came from ----------------------------------------------------------------------
@pytest.mark.parametrize(
    ("resolved", "host"),
    [
        ("https://registry.npmjs.org/a/-/a-1.0.0.tgz", "registry.npmjs.org"),
        ("https://bob:hunter2@NPM.Corp.Test:8443/a.tgz?token=hunter2", "npm.corp.test"),
        ("http://[::1]/a.tgz", "::1"),
        ("file:../a.tgz", None),
        ("https://", None),
        ("https://[bad/a.tgz", None),
        ("https://" + "h" * 300 + "/a.tgz", None),
        ("https://hunter2 secret/a", None),
        (5, None),
    ],
)
def test_trm_09_only_the_host_of_the_registry_is_kept(resolved: object, host: str | None) -> None:
    found = lock(a={"version": "1.0.0", "resolved": resolved})
    assert by_name(found)["a"].package_host == host
    assert "hunter2" not in repr(found)


def test_trm_09_an_index_url_is_where_every_pip_package_comes_from() -> None:
    text = b"a==1\n--index-url https://bob:hunter2@pypi.corp.test/simple\nb==1\n"
    found = parse_manifest(text, "requirements.txt")
    assert {p.package_host for p in found.packages} == {"pypi.corp.test"}
    assert "hunter2" not in repr(found)
    extra = parse_manifest(b"a==1\n--extra-index-url https://x.test/simple\n", "requirements.txt")
    assert extra.packages[0].package_host is None  # either of the two: it cannot be told


# Lookalikes -------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [("reqeusts", "requests", 1), ("requests", "requests", 0), ("request", "requests", 1),
     ("abc", "cab", 2), ("ca", "abc", 3), ("", "ab", 2), ("kitten", "sitting", 3)],
)  # fmt: skip
def test_trm_09_t02_swapped_letters_count_as_one_edit(left: str, right: str, expected: int) -> None:
    assert distance(left, right) == distance(right, left) == expected


@pytest.mark.parametrize(
    ("ecosystem", "name", "popular"),
    [
        ("pypi", "reqeusts", "requests"),
        ("pypi", "requsts", "requests"),
        ("pypi", "requ3sts", "requests"),
        ("pypi", "djang0", "django"),
        ("pypi", "crytography", "cryptography"),
        ("pypi", "beautifulsuop4", "beautifulsoup4"),
        ("pypi", "pythondateutil", "python-dateutil"),
        ("npm", "crossenv", "cross-env"),
        ("npm", "electorn", "electron"),
        ("npm", "loadash", "lodash"),
        ("npm", "expres", "express"),
        ("npm", "axois", "axios"),
        ("npm", "@bable/core", "@babel/core"),
    ],
)
def test_trm_09_t02_a_near_miss_of_a_popular_name_is_a_lookalike(
    ecosystem: str, name: str, popular: str
) -> None:
    assert lookalike_of(ecosystem, name) == popular


@pytest.mark.parametrize(
    ("ecosystem", "name"),
    [("npm", "ms"), ("npm", "qs"), ("npm", "ws"), ("npm", "xs"), ("npm", "wsa"), ("pypi", "sixx"),
     ("npm", "@babel/corre"), ("npm", "requests-of-our-own"), ("npm", "my-app"), ("pypi", "")],
)  # fmt: skip
def test_trm_09_short_names_and_a_known_publisher_are_left_alone(ecosystem: str, name: str) -> None:
    assert lookalike_of(ecosystem, name) is None


# Real packages, each pair one letter apart. A false alarm on one of them would make people stop
# reading the list.
REAL_PAIRS = {
    "pypi": """
        psycopg2 psycopg | oauthlib authlib | chardet cchardet | uritemplate uri-template |
        aiofiles aiofile | markdown markdown2 | pymysql pymssql | pycryptodome pycryptodomex |
        cssselect2 cssselect | cattrs attrs | rfc3986 rfc3987 | tensorboard tensorboardx |
        pypdf2 pypdf | iso8601 ciso8601 | constructs construct | tablib tblib |
        schedule schedula | gsutil psutil | dparse parse | spglib svglib | futures future |
        unicorn uvicorn | dataset datasets | retry2 retry | pybase62 pybase64 | sparse parse |
        grapheme graphene | types-boto types-boto3 | fastai fastapi | scrypt bcrypt |
        pyopencl pyopengl | pycaret pycares | requests-ntlm2 requests-ntlm |
        google-cloud-filestore google-cloud-firestore
    """,
    "npm": """
        preact react | eslint tslint | safe-buffer safer-buffer | globals global |
        https-proxy-agent http-proxy-agent | onetime one-time | inquirer enquirer |
        camelcase camel-case | object-assign object.assign | colors color | extend xtend |
        word-wrap wordwrap | uglify-js uglify-es | gaxios axios | is-regex is-regexp |
        through2 through | d3-time d3-timer | redent dedent | prompts prompt | stylus stylis |
        trough through | query-string querystring | progress nprogress | echarts recharts |
        mysql2 mysql | simple-git simple-get | duplexer2 duplexer | cli-table3 cli-table |
        asn1js asn1.js | flatten flatted | parseuri parseurl | graphiql graphql |
        ansi-color ansi-colors | is-window is-windows | tldjs tldts | json3 json5
    """,
}
PAIRS = [
    (ecosystem, *pair.split()) for ecosystem, text in REAL_PAIRS.items() for pair in text.split("|")
]


def test_trm_09_real_packages_with_close_names_are_not_lookalikes() -> None:
    assert len(PAIRS) >= 50
    assert all(distance(a, b) == 1 for _, a, b in PAIRS)
    wrong = [(e, name) for e, *pair in PAIRS for name in pair if lookalike_of(e, name)]
    assert wrong == []


@pytest.mark.parametrize(("ecosystem", "at_most"), [("pypi", 0.012), ("npm", 0.005)])
def test_trm_09_real_names_that_are_not_on_our_list_are_seldom_reported(
    ecosystem: str, at_most: float
) -> None:
    """The less popular part of the list stands in for the real packages we do not know."""
    names = list(_names(ecosystem))
    unknown = names[8000:]
    scopes = {n.split("/")[0] for n in names[:8000] if n.startswith("@")}
    reported = [n for n in unknown if n.split("/")[0] not in scopes and nearest(ecosystem, n)]
    assert len(reported) / len(unknown) < at_most


def test_trm_09_the_packages_of_our_own_frontend_raise_nothing() -> None:
    file = Path(__file__).parents[3] / "frontend" / "package-lock.json"
    found = parse_manifest(file.read_bytes(), file.name).packages
    assert len(found) > 300
    assert [p.name for p in found if lookalike_of("npm", p.name)] == []


def test_trm_09_a_very_long_name_costs_nothing() -> None:
    assert lookalike_of("npm", "a" * 214) is None
    assert "requests" in known_names("pypi")
    assert lookalike_of("maven", "reqeusts") is None


# What is new since the last list ----------------------------------------------------------------
def test_trm_09_t03_two_lockfiles_give_the_new_packages() -> None:
    before = lock(a="1.0.0", b="1.0.0", gone="1.0.0").packages
    after = lock(a="1.0.0", b="1.1.0", fresh="0.0.1").packages
    assert changes_between(before, after) == [
        Change("npm", "fresh", "new", None, "0.0.1"),
        Change("npm", "b", "version_changed", "1.0.0", "1.1.0"),
    ]


def test_trm_09_the_same_list_again_has_no_changes() -> None:
    packages = lock(a="1.0.0", b="1.0.0").packages
    assert changes_between(packages, list(reversed(packages))) == []


def test_trm_09_one_of_several_copies_going_away_is_no_change() -> None:
    def nested(version: str) -> dict[str, Any]:
        return {"version": "1.0.0", "dependencies": {"a": version}}

    both = lock(**{"a": "1.0.0", "b": nested("2"), "b/node_modules/a": "2.0.0"}).packages
    one = lock(a="1.0.0", b=nested("1")).packages
    assert {p.version for p in both if p.name == "a"} == {"1.0.0", "2.0.0"}
    assert changes_between(both, one) == []
    assert changes_between(one, both) == [Change("npm", "a", "version_changed", "1.0.0", "2.0.0")]


def test_trm_09_a_range_that_was_edited_is_no_change_but_a_pin_is() -> None:
    def pip(text: str) -> list[Package]:
        return parse_manifest(text.encode(), "requirements.txt").packages

    assert changes_between(pip("a>=1\n"), pip("a>=2\n")) == []
    assert changes_between(pip("a>=1\n"), pip("a==2\n")) == [
        Change("pypi", "a", "version_changed", None, "2")
    ]
    assert changes_between(pip("a==2\n"), pip("a>=2\n")) == [
        Change("pypi", "a", "version_changed", "2", None)
    ]
