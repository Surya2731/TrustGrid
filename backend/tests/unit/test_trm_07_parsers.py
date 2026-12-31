"""TRM-07: reading requirements.txt, package-lock.json, package.json and CycloneDX SBOMs."""

import json
import time
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from trustgrid.core.errors import InvalidFileError
from trustgrid.supply.model import Manifest, Package
from trustgrid.supply.parsers import common, parse_manifest


def req(text: str) -> Manifest:
    return parse_manifest(text.encode(), "requirements.txt")


def js(document: object, name: str = "package-lock.json") -> Manifest:
    return parse_manifest(json.dumps(document).encode(), name)


def lock(packages: dict[str, Any], version: int = 3) -> Manifest:
    return js({"lockfileVersion": version, "packages": packages})


def by_name(manifest: Manifest) -> dict[str, Package]:
    return {p.name: p for p in manifest.packages}


def refused(call: Any, *args: Any) -> InvalidFileError:
    with pytest.raises(InvalidFileError) as caught:
        call(*args)
    return caught.value


# requirements.txt -------------------------------------------------------------------------------
def test_trm_07_t01_pinned_requirements_give_names_and_versions() -> None:
    found = req("requests==2.31.0\nFlask_SQLAlchemy==3.1.1\n")

    assert [(p.name, p.version) for p in found.packages] == [
        ("requests", "2.31.0"),
        ("flask-sqlalchemy", "3.1.1"),  # PEP 503
    ]
    assert all(p.pinned and p.direct and p.depth == 1 for p in found.packages)
    assert found.packages[1].path == ("flask-sqlalchemy",)
    assert found.problems == []


@pytest.mark.parametrize(
    "line", ["requests>=2", "requests", "requests==2.*", "requests~=2.1", "requests>=2,<3"]
)
def test_trm_07_t04_an_unpinned_requirement_is_marked(line: str) -> None:
    (package,) = req(line).packages

    assert package.pinned is False
    assert package.version is None
    assert package.requirement == line


def test_trm_07_everything_pip_allows_in_a_requirement_is_understood() -> None:
    found = req(
        "# a comment\n"
        "\n"
        "requests[security,socks] == 2.31.0 ; python_version >= '3.8'  # why\n"
        "cryptography==41.0.5 \\\n"
        "    --hash=sha256:aaaa \\\n"
        "    --hash=sha256:bbbb\n"
        "zope.interface (>=5,<6)\n"
        "torch===2.1.0+cu118\r\n"
        "foo==1.0 --config-settings=x=y\n"
    )

    assert found.problems == []
    assert [(p.name, p.version) for p in found.packages] == [
        ("requests", "2.31.0"),
        ("cryptography", "41.0.5"),
        ("zope-interface", None),
        ("torch", "2.1.0+cu118"),
        ("foo", "1.0"),
    ]
    assert "--hash" not in found.packages[1].requirement


def test_trm_07_a_range_that_cannot_be_read_is_kept_as_any_version_and_listed() -> None:
    found = req("good==1.0\nrequests>=abc\n")
    kept = by_name(found)["requests"]
    assert (kept.version, kept.pinned, kept.requirement) == (None, False, "requests>=abc")
    (problem,) = found.problems
    assert (problem.line, problem.left_out) == (2, True)
    assert "requests: the version range cannot be read" in problem.message


@pytest.mark.parametrize(
    ("line", "says"),
    [
        ("-r base.txt", "-r points to base.txt"),
        ("-rbase.txt", "-r points to base.txt"),
        ("--requirement=base.txt", "-r points to base.txt"),
        ("-c limits.txt", "-c points to limits.txt"),
        ("-r https://bob:hunter2@files.test/r.txt", "-r points to another file"),
        ("-e .", "editable"),
        ("-e git+https://bob:hunter2@git.test/x.git#egg=x", "editable"),
        ("https://bob:hunter2@files.test/x-1.0.tar.gz", "address or a folder"),
        ("git+https://bob:hunter2@git.test/x.git", "address or a folder"),
        ("x @ https://bob:hunter2@files.test/x.whl", "address or a folder"),
        ("./local/x", "address or a folder"),
        ("C:\\work\\x", "address or a folder"),
        ("x-1.0-py3-none-any.whl", "address or a folder"),
        ("--index-url https://bob:hunter2@pypi.test/simple", "--index-url was skipped"),
        ("--no-binary :all:", "--no-binary is not a package"),
        ("requests>=2 <3", "not a requirement"),
        ("requests=2.0", "not a requirement"),
        ("${NAME}==1", "not a requirement"),
        ("a" * 300 + "==1", "not a requirement"),
        ("x==1.0" + "0" * 80, "not a requirement"),
        ("x" + " " * 200_000 + "y", "too long"),
    ],
)
def test_trm_07_lines_that_cannot_be_used_are_listed_and_never_followed(
    line: str, says: str
) -> None:
    found = req(f"good==1.0\n{line}\nalso-good==2.0\n")

    assert [p.name for p in found.packages] == ["good", "also-good"]
    (problem,) = found.problems
    assert problem.line == 2
    assert says in problem.message
    assert "hunter2" not in problem.message  # an address can hold a password


def test_trm_07_each_package_appears_once_per_version() -> None:
    found = req("a==1.0\nA==1.0.0\na==2.0\na>=1\na>=1\n")
    assert [(p.version, p.requirement) for p in found.packages] == [
        ("1.0", "a==1.0"),
        ("2.0", "a==2.0"),
        (None, "a>=1"),
    ]


def test_trm_07_a_file_written_by_powershell_is_read() -> None:
    data = "requests==2.31.0\r\n".encode("utf-16")
    assert parse_manifest(data, "requirements.txt").packages[0].version == "2.31.0"


# package-lock.json ------------------------------------------------------------------------------
NESTED = {
    "": {"dependencies": {"express": "^4.17.0"}, "devDependencies": {"@types/node": "^20.0.0"}},
    "node_modules/express": {"version": "4.17.1", "dependencies": {"body-parser": "1.19.0"}},
    "node_modules/body-parser": {"version": "1.19.0", "dependencies": {"qs": "6.7.0"}},
    "node_modules/body-parser/node_modules/qs": {"version": "6.7.0"},
    "node_modules/@types/node": {"version": "20.1.0", "dev": True, "dependencies": {"qs": "^6"}},
    "node_modules/qs": {"version": "6.12.0", "dev": True},
}


@pytest.mark.parametrize("version", [2, 3])
def test_trm_07_t02_a_nested_lockfile_gives_the_whole_tree_with_depth(version: int) -> None:
    found = lock(NESTED, version)

    assert found.kind == "package_lock"
    assert {(p.name, p.version, p.depth, p.path, p.direct, p.dev) for p in found.packages} == {
        ("express", "4.17.1", 1, ("express",), True, False),
        ("@types/node", "20.1.0", 1, ("@types/node",), True, True),
        ("body-parser", "1.19.0", 2, ("express", "body-parser"), False, False),
        ("qs", "6.7.0", 3, ("express", "body-parser", "qs"), False, False),
        ("qs", "6.12.0", 2, ("@types/node", "qs"), False, True),
    }
    assert by_name(found)["express"].requirement == "^4.17.0"
    assert found.problems == []


def test_trm_07_t02_lockfile_version_1_gives_the_same_tree() -> None:
    found = js(
        {
            "lockfileVersion": 1,
            "dependencies": {
                "express": {"version": "4.17.1", "requires": {"body-parser": "1.19.0"}},
                "body-parser": {
                    "version": "1.19.0",
                    "requires": {"qs": "6.7.0"},
                    "dependencies": {"qs": {"version": "6.7.0"}},
                },
                "old-name": {"version": "npm:lodash@4.17.20", "dev": True},
            },
        }
    )

    assert [(p.name, p.version, p.path, p.dev) for p in found.packages] == [
        ("express", "4.17.1", ("express",), False),
        ("lodash", "4.17.20", ("lodash",), True),
        ("body-parser", "1.19.0", ("express", "body-parser"), False),
        ("qs", "6.7.0", ("express", "body-parser", "qs"), False),
    ]
    assert "does not say which packages are direct" in found.problems[0].message


def test_trm_07_a_package_is_shown_at_its_shortest_path() -> None:
    found = lock(
        {
            "": {"dependencies": {"a": "1", "z": "1"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}},
            "node_modules/b": {"version": "1.0.0", "dependencies": {"c": "1"}},
            "node_modules/c": {"version": "1.0.0"},
            "node_modules/z": {"version": "1.0.0", "dependencies": {"c": "1"}},
        }
    )
    assert by_name(found)["c"].path == ("z", "c")


def test_trm_07_an_alias_is_the_package_it_stands_for() -> None:
    found = lock(
        {
            "": {"dependencies": {"nice": "npm:ugly@^1"}},
            "node_modules/nice": {"name": "ugly", "version": "1.2.0"},
        }
    )
    assert [(p.name, p.version, p.requirement) for p in found.packages] == [
        ("ugly", "1.2.0", "npm:ugly@^1")
    ]


def test_trm_07_what_a_workspace_needs_is_direct_and_links_are_not_packages() -> None:
    found = lock(
        {
            "": {"workspaces": ["packages/*"], "dependencies": {"web": "*"}},
            "node_modules/web": {"link": True, "resolved": "packages/web"},
            "packages/web": {"version": "1.0.0", "dependencies": {"a": "^1", "b": "^1"}},
            "packages/web/node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1"}},
            "node_modules/a": {"version": "2.0.0"},
            "node_modules/b": {"version": "1.5.0"},
        }
    )
    assert {(p.name, p.version, p.depth) for p in found.packages} >= {
        ("a", "1.0.0", 1),
        ("b", "1.5.0", 1),
    }
    assert "web" not in by_name(found)


def test_trm_07_a_circle_of_packages_ends() -> None:
    found = lock(
        {
            "": {"dependencies": {"a": "1"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}},
            "node_modules/b": {"version": "1.0.0", "dependencies": {"a": "1"}},
            "node_modules/x": {"version": "1.0.0", "dependencies": {"y": "1"}},
            "node_modules/y": {"version": "1.0.0", "dependencies": {"x": "1"}},
        }
    )
    assert {n: p.depth for n, p in by_name(found).items()} == {"a": 1, "b": 2, "x": 1, "y": 2}
    assert "does not say what needs x" in found.problems[0].message


def test_trm_07_a_dependency_the_lockfile_lacks_is_kept_as_unpinned() -> None:
    found = lock(
        {
            "": {"dependencies": {"a": "^1", "gone": "^2"}},
            "node_modules/a": {"version": "1.0.0", "optionalDependencies": {"fsevents": "*"}},
        }
    )
    gone = by_name(found)["gone"]
    assert (gone.pinned, gone.requirement, gone.direct) == (False, "^2", True)
    assert "gone: asked for but not in the lockfile" in found.problems[0].message
    assert "fsevents" not in by_name(found)  # optional, and simply not installed


def test_trm_07_a_package_from_git_is_a_problem_and_its_address_is_not_repeated() -> None:
    found = js(
        {
            "lockfileVersion": 1,
            "dependencies": {
                "mine": {
                    "version": "git+https://bob:hunter2@git.test/m.git#abc",
                    "requires": {"a": "1"},
                },
                "a": {"version": "1.0.0"},
            },
        }
    )  # fmt: skip
    assert [(p.name, p.path) for p in found.packages] == [("a", ("mine", "a"))]
    text = " ".join(p.message for p in found.problems)
    assert "mine: comes from an address" in text
    assert "hunter2" not in text


# package.json -----------------------------------------------------------------------------------
def test_trm_07_package_json_gives_direct_dependencies_only() -> None:
    found = js(
        {
            "dependencies": {
                "a": "1.2.3", "b": "^1.0.0", "c": "latest", "@s/d": "npm:real@~2.0", "": "1.0.0",
                "g": "git+https://bob:hunter2@git.test/g.git", "u": "someone/repo", "n": 5,
            },
            "devDependencies": {"t": ">=1 <2"},
        },
        "package.json",
    )  # fmt: skip

    assert {(p.name, p.version, p.pinned, p.dev) for p in found.packages} == {
        ("a", "1.2.3", True, False),
        ("b", None, False, False),
        ("c", None, False, False),
        ("real", None, False, False),
        ("t", None, False, True),
    }
    assert len(found.problems) == 4
    assert not any("hunter2" in p.message for p in found.problems)


def test_trm_07_a_package_json_with_no_dependencies_is_fine() -> None:
    found = js({"name": "x", "dependencies": {}}, "package.json")
    assert (found.kind, found.packages, found.problems) == ("package_json", [], [])


# CycloneDX --------------------------------------------------------------------------------------
def component(purl: str, **more: Any) -> dict[str, Any]:
    return {"type": "library", "bom-ref": purl, "name": purl.split("/")[-1], "purl": purl, **more}


def test_trm_07_a_cyclonedx_sbom_gives_packages_of_both_kinds_with_their_paths() -> None:
    pip, npm, deep = (
        "pkg:pypi/Flask_Cors@4.0.0",
        "pkg:npm/%40scope/a@1.0.0?arch=x",
        "pkg:npm/qs@6.7.0",
    )
    found = js(
        {
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"bom-ref": "app", "name": "app"}},
            "components": [
                component(pip),
                component(npm, components=[component(deep)]),
                component("pkg:maven/org/x@1"),
                component("pkg:pypi/loose"),
                component("pkg:npm/tool@1.0.0", scope="excluded"),
            ],
            "dependencies": [
                {"ref": "app", "dependsOn": [pip, npm, "pkg:npm/tool@1.0.0", "nowhere"]},
                {"ref": npm, "dependsOn": ["pkg:maven/org/x@1"]},
                {"ref": "pkg:maven/org/x@1", "dependsOn": [deep, npm]},
            ],
        },
        "bom.json",
    )  # fmt: skip
    packages = by_name(found)

    assert found.kind == "cyclonedx"
    assert packages["flask-cors"].ecosystem == "pypi"
    assert (packages["@scope/a"].version, packages["@scope/a"].depth) == ("1.0.0", 1)
    assert packages["qs"].path == ("@scope/a", "x@1", "qs")  # through a package we do not check
    assert packages["tool"].dev is True
    assert packages["loose"].pinned is False
    text = " ".join(p.message for p in found.problems)
    assert "1 component is neither a pip nor an npm package" in text
    assert "nowhere: named in the dependency graph" in text
    assert "loose has no readable version" in text
    assert "what needs loose" in text


def test_trm_07_an_sbom_without_a_graph_says_so() -> None:
    found = js({"bomFormat": "CycloneDX", "components": [component("pkg:npm/a@1.0.0")]}, "x.json")
    assert found.packages[0].direct
    assert "does not say which package needs which" in found.problems[0].message


# Bad input --------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("data", "name", "reason"),
    [
        (b'{"lockfileVersion": 3,\n "packages": {', "package-lock.json", "bad_json"),
        (b"[1]", "package-lock.json", "bad_shape"),
        (b"", "requirements.txt", "empty"),
        (b" \n ", "package.json", "empty"),
        (b"\xff\xfe\x00", "requirements.txt", "bad_encoding"),
        (b"a\x00b", "requirements.txt", "bad_encoding"),
        (b"\x89PNG\r\n", "requirements.txt", "bad_encoding"),
        (b"[" * 200_000, "package.json", "too_deep"),
        (b'{"a":' * 200_000, "package.json", "too_deep"),
        (b'{"lockfileVersion": ' + b"9" * 5000 + b"}", "package-lock.json", "bad_json"),
        (b'{"lockfileVersion": 9}', "package-lock.json", "unsupported_version"),
        (b'{"lockfileVersion": 3, "packages": 5}', "package-lock.json", "bad_shape"),
        (b'{"hello": 1}', "x.json", "unknown_kind"),
        (b'{"spdxVersion": "SPDX-2.3"}', "x.json", "unsupported_kind"),
        (b"a: 1", "pnpm-lock.yaml", "unsupported_kind"),
        (b"a", "notes.md", "unknown_kind"),
        (b"# only a comment", "requirements.txt", "no_packages"),
        (b"-r base.txt", "requirements.txt", "no_packages"),
        (b'{"dependencies": []}', "package.json", "bad_shape"),
    ],
)
def test_trm_07_t03_a_malformed_file_gives_a_clear_error(
    data: bytes, name: str, reason: str
) -> None:
    error = refused(parse_manifest, data, name)
    assert error.status_code == 422
    assert isinstance(error.details, dict)
    assert error.details["reason"] == reason
    assert error.message


def test_trm_07_t03_a_json_error_names_the_line() -> None:
    error = refused(parse_manifest, b'{\n"a": 1,\n}', "package.json")
    assert "line 3" in error.message or "line 2" in error.message


def test_trm_07_the_wrong_kind_is_refused() -> None:
    assert refused(parse_manifest, b"{}", "x.json", "cyclonedx").message
    assert refused(parse_manifest, b"{}", "x.json", "package_lock").message


def test_trm_07_names_that_could_not_be_stored_or_shown_are_left_out() -> None:
    found = lock(
        {
            "": {"dependencies": {"ok": "1"}},
            "node_modules/ok": {"version": "1.0.0"},
            "node_modules/\ud800": {"version": "1.0.0"},
            "node_modules/<script>": {"version": "1.0.0"},
            "node_modules/a\u202eb": {"version": "1.0.0"},
            "node_modules/n": {"version": "1.0.0 \ud800"},
            "node_modules/list": [],
        }
    )
    assert set(by_name(found)) == {"ok", "n"}
    assert by_name(found)["n"].pinned is False
    for text in [m.message for m in found.problems] + [p.requirement for p in found.packages]:
        text.encode()  # no half characters, which the database would refuse
        assert text.isprintable()


def test_trm_07_too_many_packages_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(common, "MAX_PACKAGES", 3)
    assert "more than 3" in refused(req, "a==1\nb==1\nc==1\nd==1").message


def test_trm_07_many_problems_are_counted_not_all_listed() -> None:
    found = req("ok==1\n" + "-e .\n" * 500)
    assert len(found.problems) == common.MAX_PROBLEMS + 1
    assert found.problems[-1].message == "And 300 more like these"


def test_trm_07_a_very_long_chain_is_read_quickly_with_a_shortened_path() -> None:
    size = 15_000
    entries: dict[str, Any] = {"": {"dependencies": {"p0": "1"}}}
    for n in range(size):
        entries[f"node_modules/p{n}"] = {"version": "1.0.0", "dependencies": {f"p{n + 1}": "1"}}
    started = time.perf_counter()
    found = lock(entries)
    assert time.perf_counter() - started < 5
    last = found.packages[size - 1]
    assert last.depth == size  # the depth is the true one
    assert last.path[0] == "p0"
    assert last.path[-1] == last.name
    assert "…" in last.path
    assert len(last.path) == 24


def test_trm_07_hostile_nesting_and_link_counts_do_not_hang() -> None:
    deep = "/".join(["node_modules/" + "n" * 100] * 29)
    needs = {f"m{n}": "1" for n in range(15_000)}
    entries: dict[str, Any] = {"": {"dependencies": {"n" * 100: "1", **needs}}}
    entries |= {f"node_modules/{name}": {"version": "1.0.0"} for name in needs}
    entries |= {
        f"{deep}/node_modules/x{n}": {"version": "1.0.0", "dependencies": needs} for n in range(20)
    }
    # our own processor time, not the clock on the wall: the machine may be busy, and coverage
    # makes it several times slower. It takes 2 s, 11 s under coverage.
    started = time.process_time()
    error = refused(lock, entries)
    assert time.process_time() - started < 30
    assert "dependency links" in error.message

    tree: dict[str, Any] = {"version": "1.0.0"}
    for _ in range(200):
        tree = {"version": "1.0.0", "dependencies": {"a": tree}}
    found = js({"lockfileVersion": 1, "dependencies": {"a": tree}})
    assert any("nested too deeply" in p.message for p in found.problems)


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=8),
    lambda inner: (
        st.lists(inner, max_size=3)
        | st.dictionaries(
            st.sampled_from(
                [
                    "", "node_modules/a", "node_modules/a/node_modules/b", "packages/w", "a", "b",
                    "version", "dependencies", "requires", "devDependencies", "name", "link",
                    "purl", "bom-ref", "components", "ref", "dependsOn", "component", "properties",
                ]
            ),
            inner,
            max_size=5,
        )
    ),
    max_leaves=25,
)  # fmt: skip


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    body=st.dictionaries(
        st.sampled_from(["packages", "dependencies", "components", "metadata", "devDependencies"]),
        JSON,
    ),
    kind=st.sampled_from(
        [{"lockfileVersion": 1}, {"lockfileVersion": 3}, {"bomFormat": "CycloneDX"}, {}]
    ),
)  # fmt: skip
def test_trm_07_any_json_is_read_or_refused_but_never_crashes(
    body: dict[str, Any], kind: dict[str, Any]
) -> None:
    try:
        found = js({**body, **kind}, "package.json")
    except InvalidFileError:
        return
    assert all(p.path[-1] == p.name and p.depth >= 1 for p in found.packages)


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=200) | st.text(max_size=200).map(lambda t: t.encode("utf-8", "replace")))
def test_trm_07_any_bytes_are_read_or_refused_but_never_crash(data: bytes) -> None:
    try:
        parse_manifest(data, "requirements.txt")
    except InvalidFileError:
        return
