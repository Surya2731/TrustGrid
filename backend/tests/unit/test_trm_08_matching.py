"""TRM-08: advisories, and matching packages against them."""

import json
from pathlib import Path
from typing import Any

import pytest

from trustgrid.supply.advisories import (
    Advisory,
    Catalog,
    bundled,
    describe_affected,
    fixed_in,
    load_catalog,
)
from trustgrid.supply.matching import match_all, match_requirement, match_version
from trustgrid.supply.model import Package
from trustgrid.supply.parsers import parse_manifest


def record(**changes: Any) -> dict[str, Any]:
    """An advisory in the shape osv.dev uses."""
    return {
        "id": "TEST-1",
        "aliases": ["CVE-2099-0001"],
        "summary": "A flaw in lib",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "Lib_X"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.5"}]}
                ],
            }
        ],
        "database_specific": {"severity": "HIGH"},
        **changes,
    }


def affected(
    *events: dict[str, str], ecosystem: str = "PyPI", name: str = "lib-x", **more: Any
) -> list[dict[str, Any]]:
    ranges = [{"type": "ECOSYSTEM", "events": list(events)}] if events else []
    return [{"package": {"ecosystem": ecosystem, "name": name}, "ranges": ranges, **more}]


def catalog(folder: Path, *records: dict[str, Any]) -> Catalog:
    for number, one in enumerate(records):
        (folder / f"{number}.json").write_text(json.dumps(one))
    return load_catalog(folder)


def one(folder: Path, **changes: Any) -> Advisory:
    (found,) = catalog(folder, record(**changes)).named("TEST-1")
    return found


def package(version: str | None, requirement: str = "", name: str = "lib-x") -> Package:
    return Package(
        "pypi", name, version, requirement or f"{name}=={version}", version is not None, True,
        False, 1, (name,),
    )  # fmt: skip


def test_trm_08_t01_a_known_bad_version_gives_a_finding_with_its_severity(tmp_path: Path) -> None:
    loaded = catalog(tmp_path, record(affected=affected(versions=["1.2.3"])))

    ((found, match),) = match_all([package("1.2.3"), package("1.2.4")], loaded)

    assert found.version == "1.2.3"
    assert match.certain
    assert match.advisory.severity == "high"
    assert match.advisory.aliases == ("CVE-2099-0001",)


def test_trm_08_t02_below_1_5_covers_1_4_9_and_not_1_5_0(tmp_path: Path) -> None:
    advisory = one(tmp_path)

    assert match_version(advisory, "1.4.9") is not None
    assert match_version(advisory, "1.5.0") is None
    assert match_version(advisory, "1.5rc1") is not None  # comes before 1.5
    assert match_version(advisory, "1.10") is None
    assert match_version(advisory, "1.4.9+local") is not None
    assert describe_affected(advisory) == "below 1.5"


def test_trm_08_t03_a_transitive_match_shows_the_path_from_the_top(tmp_path: Path) -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"a": "1"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}},
            "node_modules/b": {"version": "1.0.0", "dependencies": {"bad": "1"}},
            "node_modules/bad": {"version": "1.0.0"},
        },
    }
    loaded = catalog(
        tmp_path, record(affected=affected({"introduced": "0"}, ecosystem="npm", name="bad"))
    )
    manifest = parse_manifest(json.dumps(lock).encode(), "package-lock.json")

    ((found, match),) = match_all(manifest.packages, loaded)

    assert (found.depth, found.path) == (3, ("a", "b", "bad"))
    assert match.fixed_in is None


def test_trm_08_introduced_and_last_affected_are_inside_the_range(tmp_path: Path) -> None:
    advisory = one(tmp_path, affected=affected({"introduced": "1.2"}, {"last_affected": "1.4"}))
    tried = ("1.1", "1.2", "1.3", "1.4", "1.4.1", "1.4.post1")
    hits = [v for v in tried if match_version(advisory, v)]
    assert hits == ["1.2", "1.3", "1.4"]
    assert describe_affected(advisory) == "1.2 to 1.4"
    assert fixed_in(advisory) is None


def test_trm_08_the_fix_named_is_the_one_for_your_line_of_releases(tmp_path: Path) -> None:
    advisory = one(
        tmp_path,
        affected=affected(  # in any order
            {"introduced": "2.0"}, {"fixed": "2.2.2"}, {"introduced": "0"}, {"fixed": "1.26.19"}
        ),
    )
    old, new = match_version(advisory, "1.26.0"), match_version(advisory, "2.1")
    assert old is not None
    assert new is not None
    assert (old.fixed_in, new.fixed_in) == ("1.26.19", "2.2.2")
    assert match_version(advisory, "1.26.19") is None
    assert fixed_in(advisory) == "1.26.19, 2.2.2"  # reads well before "or later"
    assert describe_affected(advisory) == "below 1.26.19; 2.0 to below 2.2.2"


@pytest.mark.parametrize(
    ("requirement", "hit"),
    [
        ("lib-x", True),
        ("lib-x>=1", True),
        ("lib-x>=1; python_version<'4'", True),
        ("lib-x[extra]<2", True),
        ("lib-x>=1.5", False),
        ("lib-x>1.4.9,<2", True),
        ("lib-x==1.4.*", True),
        ("lib-x~=1.5", False),
        ("lib-x>=9,<1", False),  # nothing can satisfy it
        ("something that cannot be read", True),
    ],
)
def test_trm_08_an_unpinned_package_may_be_affected_and_is_never_called_certain(
    tmp_path: Path, requirement: str, hit: bool
) -> None:
    found = match_all([package(None, requirement)], catalog(tmp_path, record()))
    assert [m.certain for _, m in found] == ([False] if hit else [])


def test_trm_08_a_listed_version_is_found_by_an_open_requirement(tmp_path: Path) -> None:
    advisory = one(tmp_path, affected=affected(versions=["1.2.3"]))
    hit = match_requirement(advisory, "lib-x>=1")
    assert hit is not None
    assert not hit.certain
    assert match_requirement(advisory, "lib-x>=2") is None


def test_trm_08_a_listed_version_nobody_can_read_may_be_the_one(tmp_path: Path) -> None:
    advisory = one(tmp_path, affected=affected(versions=["2004d"]))
    hit = match_requirement(advisory, "lib-x")
    assert hit is not None
    assert not hit.certain
    assert match_version(advisory, "2004D") is not None
    assert match_version(advisory, "2005.1") is None


def test_trm_08_the_fix_named_is_not_itself_affected(tmp_path: Path) -> None:
    advisory = one(
        tmp_path,
        affected=affected({"introduced": "0"}, {"fixed": "1.5"})
        + affected({"introduced": "1.4"}, {"fixed": "1.7"}),
    )
    match = match_version(advisory, "1.0")
    assert match is not None
    assert match.fixed_in == "1.7"
    assert fixed_in(advisory) == "1.5, 1.7"


def test_trm_08_a_pinned_version_nobody_can_compare_is_not_hidden(tmp_path: Path) -> None:
    match = match_version(one(tmp_path), "2004d")
    assert match is not None
    assert not match.certain


# The files --------------------------------------------------------------------------------------
def test_trm_08_the_shipped_advisories_are_valid_and_cover_both_ecosystems() -> None:
    records = bundled()
    found = [a for some in records.values() for a in some]
    assert 20 <= len(records) <= 30
    assert {a.ecosystem for a in found} == {"pypi", "npm"}
    assert len({i for i in records if records[i][0].kind == "malicious"}) >= 3
    assert all(a.title and (a.ranges or a.versions) for a in found)


@pytest.mark.parametrize(
    ("name", "ecosystem", "package_name", "bad", "good"),
    [  # as published on osv.dev
        ("CVE-2023-32681", "pypi", "requests", "2.30.0", "2.31.0"),
        ("CVE-2020-14343", "pypi", "pyyaml", "5.3.1", "5.4"),
        ("CVE-2024-37891", "pypi", "urllib3", "2.2.1", "1.26.19"),
        ("CVE-2021-23337", "npm", "lodash", "4.17.20", "4.17.21"),
        ("CVE-2022-24999", "npm", "qs", "6.7.0", "6.7.3"),
        ("GHSA-pjwm-rvh2-c87w", "npm", "ua-parser-js", "0.7.29", "0.7.28"),
        ("GHSA-mh6f-8j2x-4483", "npm", "event-stream", "3.3.6", "3.3.5"),
        ("mal-2025-46969", "npm", "chalk", "5.6.1", "5.6.0"),
        ("PYSEC-2024-154", "pypi", "ultralytics", "8.3.41", "8.3.40"),
    ],
)
def test_trm_08_shipped_advisories_draw_the_line_where_they_should(
    tmp_path: Path, name: str, ecosystem: str, package_name: str, bad: str, good: str
) -> None:
    (advisory,) = [
        a
        for a in load_catalog(tmp_path).named(name)
        if (a.ecosystem, a.package) == (ecosystem, package_name)
    ]
    assert match_version(advisory, bad) is not None
    assert match_version(advisory, good) is None


def test_trm_08_a_new_or_changed_file_applies_at_once(tmp_path: Path) -> None:
    assert load_catalog(tmp_path / "missing").problems == []
    assert load_catalog(tmp_path).named("TEST-1") == []
    first = one(tmp_path)
    assert first.package == "lib-x"  # names compared as pip does
    assert load_catalog(tmp_path) is load_catalog(tmp_path)  # not read again for nothing
    (tmp_path / "0.json").write_text(json.dumps(record(summary="Changed text, longer")))
    assert load_catalog(tmp_path).named("TEST-1")[0].title == "Changed text, longer"
    (tmp_path / "0.json").unlink()
    assert load_catalog(tmp_path).named("TEST-1") == []


def test_trm_08_your_own_record_replaces_a_shipped_one(tmp_path: Path) -> None:
    mine = record(id="GHSA-j8r2-6x86-q33q", summary="Ours")
    assert [a.title for a in catalog(tmp_path, mine).named("ghsa-J8R2-6x86-q33q")] == ["Ours"]


@pytest.mark.parametrize(
    ("text", "says"),
    [
        ("{", "not valid JSON"),
        ("[" * 200_000, "nested too deeply"),
        ("7", "record 1"),
        ('{"id": "X"}{', "not valid JSON"),
        (json.dumps({"summary": "no id"}), "id"),
        (json.dumps(record(affected=affected({"introduced": "one"}))), "'one' is not a version"),
        (json.dumps(record(affected=affected({"fixed": "1.0"}))), "start with introduced"),
        (json.dumps(record(affected=affected({"limit": "1.0"}))), "each event needs"),
        (json.dumps(record(affected=affected())), "needs ranges or versions"),
        (json.dumps(record(affected=affected(versions=["1"], name="a b"))), "not a package name"),
        (json.dumps(record(database_specific={"severity": "AWFUL"})), "severity must be"),
    ],
)
def test_trm_08_a_bad_file_is_reported_and_skipped(tmp_path: Path, text: str, says: str) -> None:
    (tmp_path / "bad.json").write_text(text)
    (tmp_path / "good.json").write_text(json.dumps([record(id="GOOD-1")]))
    (tmp_path / "note.txt").write_text("ignored")

    loaded = load_catalog(tmp_path)

    assert loaded.named("GOOD-1")
    assert loaded.named("CVE-2023-32681")
    ((problem),) = loaded.problems
    assert problem.file == "bad.json"
    assert says in problem.message


def test_trm_08_unknown_severity_does_not_look_harmless_and_malware_is_told_apart(
    tmp_path: Path,
) -> None:
    loaded = catalog(
        tmp_path,
        record(id="A", database_specific=None),
        record(id="MAL-2099-1", database_specific=None),
        record(id="B", withdrawn="2099-01-01T00:00:00Z"),
        record(id="C", affected=affected({"introduced": "0"}, ecosystem="Go")),
    )
    assert [(a.kind, a.severity) for a in loaded.named("A")] == [("vulnerable", "high")]
    assert [(a.kind, a.severity) for a in loaded.named("MAL-2099-1")] == [("malicious", "critical")]
    assert loaded.named("B") == loaded.named("C") == []
    assert loaded.problems == []
