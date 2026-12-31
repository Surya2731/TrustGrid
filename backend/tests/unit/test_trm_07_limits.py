"""TRM-07: files made to be expensive, and files whose gaps must be seen."""

import json
import time
import tracemalloc
from typing import Any

import pytest

from trustgrid.core.errors import InvalidFileError
from trustgrid.supply.model import Manifest
from trustgrid.supply.parsers import parse_manifest


def js(document: object, name: str = "package-lock.json") -> Manifest:
    return parse_manifest(json.dumps(document).encode(), name)


def left_out(manifest: Manifest) -> list[str]:
    return [p.message for p in manifest.problems if p.left_out]


def test_trm_07_a_small_nested_lockfile_cannot_fill_the_memory() -> None:
    """2 MB of nested copies used to take over 2 GB: every copy kept its whole way up."""
    leaves = {f"x{n}": {"version": "1.0.0", "requires": {"z": "1"}} for n in range(38_000)}
    tree: dict[str, Any] = {"n" * 112: {"version": "1.0.0", "dependencies": leaves}}
    for _ in range(27):
        tree = {"n" * 112: {"version": "1.0.0", "dependencies": tree}}
    tree["z"] = {"version": "1.0.0"}
    data = json.dumps({"lockfileVersion": 1, "dependencies": tree}).encode()
    del tree, leaves
    assert len(data) < 2_500_000
    tracemalloc.start()
    try:
        with pytest.raises(InvalidFileError, match="nested"):
            parse_manifest(data, "package-lock.json")
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 150_000_000


def test_trm_07_a_large_ordinary_lockfile_stays_small_in_memory() -> None:
    entries: dict[str, Any] = {"": {"dependencies": {f"p{n}": "1" for n in range(5_000)}}}
    for n in range(5_000):
        entries[f"node_modules/p{n}"] = {"version": "1.0.0", "dependencies": {"q": "1"}}
        entries[f"node_modules/p{n}/node_modules/q"] = {"version": f"1.0.{n}"}
    data = json.dumps({"lockfileVersion": 3, "packages": entries}).encode()
    tracemalloc.start()
    try:
        found = parse_manifest(data, "package-lock.json")
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(found.packages) == 10_000
    assert peak < 100_000_000


def test_trm_07_a_requirement_with_many_clauses_is_kept_as_any_version_and_listed() -> None:
    clauses = ",".join(f"!=1.{n}" for n in range(50))
    found = parse_manifest(f"ok==1.0\nlib{clauses}\n".encode(), "requirements.txt")
    lib = found.packages[1]
    assert (lib.name, lib.version, lib.pinned) == ("lib", None, False)
    assert "any version" in left_out(found)[0]


def test_trm_07_thousands_of_long_requirements_are_read_in_reasonable_time() -> None:
    body = "\n".join(f"p{n}" + ",".join(f"!={n}.{m}" for m in range(50)) for n in range(4_000))
    short = "\n".join(f"q{n}" + ",".join(f"!={n}.{m}" for m in range(12)) for n in range(4_000))
    started = time.process_time()
    found = parse_manifest(f"{body}\n{short}".encode(), "requirements.txt")
    assert time.process_time() - started < 20  # about 1 s; more than 55 s before
    assert len(found.packages) == 8_000


def test_trm_07_the_same_line_over_and_over_is_refused() -> None:
    with pytest.raises(InvalidFileError, match="lines"):
        parse_manifest(b"a>=1,!=1.5\n" * 200_000, "requirements.txt")


def test_trm_07_generated_component_ids_never_collide_with_real_ones() -> None:
    parts = [
        {"bom-ref": "component 1", "name": "requests", "purl": "pkg:pypi/requests@2.28.1"},
        {"name": "a", "purl": "pkg:pypi/a@1"},
        {"bom-ref": "component 1", "name": "b", "purl": "pkg:pypi/b@1"},
        {"bom-ref": "component 2", "name": "c", "purl": "pkg:pypi/c@1"},
    ]
    found = js({"bomFormat": "CycloneDX", "components": parts}, "bom.json")
    assert {p.name for p in found.packages} == {"requests", "a", "b", "c"}


def test_trm_07_a_dependency_that_is_dropped_is_always_listed() -> None:
    found = js(
        {
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"ok": "1", "mine": "github:x/y", "lib": "file:../lib"}},
                "node_modules/ok": {
                    "version": "1.0.0",
                    "dependencies": {"theirs": "git+ssh://git@h.test/x", "gone": "^1"},
                },
                "node_modules/lib": {"link": True, "resolved": "../lib"},
            },
        }
    )
    text = " ".join(left_out(found))
    for name in ("mine", "theirs", "gone", "lib"):
        assert name in text
    assert found.problem_count == 4
    assert {p.name for p in found.packages} == {"ok", "gone"}


def test_trm_07_an_sbom_that_names_parts_it_does_not_hold_is_not_complete() -> None:
    graph = [{"ref": "a", "dependsOn": ["b"]}]
    part = {"bom-ref": "a", "name": "a", "purl": "pkg:npm/a@1.0.0"}
    found = js({"bomFormat": "CycloneDX", "components": [part], "dependencies": graph}, "b.json")
    assert found.problem_count == 1


def test_trm_07_one_component_of_another_kind_reads_well() -> None:
    parts = [
        {"bom-ref": "a", "name": "a", "purl": "pkg:npm/a@1.0.0"},
        {"bom-ref": "m", "name": "m", "purl": "pkg:maven/o/m@1"},
    ]
    graph = [{"ref": "a", "dependsOn": ["m"]}]
    found = js({"bomFormat": "CycloneDX", "components": parts, "dependencies": graph}, "b.json")
    assert [p.message for p in found.problems] == [
        "1 component is neither a pip nor an npm package, so it is not checked: m"
    ]
    assert found.problem_count == 0


def test_trm_07_what_only_describes_the_file_is_not_a_gap() -> None:
    old = js({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}}})
    assert old.problems
    assert old.problem_count == 0
    options = parse_manifest(b"a==1\n-c limits.txt\n--pre\n-i https://x.test\n", "requirements.txt")
    assert len(options.problems) == 3
    assert options.problem_count == 0
