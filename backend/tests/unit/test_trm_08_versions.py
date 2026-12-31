"""TRM-08: versions compare the way pip and npm compare them."""

import itertools
import random

import pytest
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import Version

from trustgrid.supply.names import allowed_versions
from trustgrid.supply.versions import contains, exact_npm, overlap, spans_of, version_key

# The ordering example published in PEP 440 ("Summary of permitted suffixes and relative ordering")
PEP_440 = [
    "1.dev0",
    "1.0.dev456",
    "1.0a1",
    "1.0a2.dev456",
    "1.0a12.dev456",
    "1.0a12",
    "1.0b1.dev456",
    "1.0b2",
    "1.0b2.post345.dev456",
    "1.0b2.post345",
    "1.0rc1.dev456",
    "1.0rc1",
    "1.0",
    "1.0+abc.5",
    "1.0+abc.7",
    "1.0+5",
    "1.0.post456.dev34",
    "1.0.post456",
    "1.0.15",
    "1.1.dev1",
]
# The ordering examples published on semver.org (item 11)
SEMVER = [
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-beta.2",
    "1.0.0-beta.11",
    "1.0.0-rc.1",
    "1.0.0",
    "2.0.0",
    "2.1.0",
    "2.1.1",
]


@pytest.mark.parametrize(("ecosystem", "order"), [("pypi", PEP_440), ("npm", SEMVER)])
def test_trm_08_versions_sort_as_the_published_examples_say(
    ecosystem: str, order: list[str]
) -> None:
    keys = [version_key(ecosystem, v) for v in order]
    assert None not in keys
    for (i, a), (j, b) in itertools.combinations(enumerate(keys), 2):
        assert a is not None
        assert b is not None
        assert a < b, (order[i], order[j])


@pytest.mark.parametrize(
    ("ecosystem", "a", "b"),
    [
        ("pypi", "1.0", "1.0.0"),
        ("pypi", "v1.0-ALPHA.1", "1.0a1"),
        ("pypi", "1.0-1", "1.0.post1"),
        ("pypi", "1.0c1", "1.0rc1"),
        ("npm", "1.0.0+build.1", "1.0.0+build.2"),  # build metadata does not count
        ("npm", "v1.2.3", "1.2.3"),
    ],
)
def test_trm_08_different_spellings_of_one_version_are_equal(
    ecosystem: str, a: str, b: str
) -> None:
    assert version_key(ecosystem, a) == version_key(ecosystem, b) is not None


def test_trm_08_an_epoch_wins_and_numbers_are_not_text() -> None:
    def key(text: str) -> tuple[object, ...]:
        found = version_key("pypi", text)
        assert found is not None
        return found

    assert key("2013.10") < key("1!1.0")
    assert key("1.9") < key("1.10")


@pytest.mark.parametrize("text", ["", "abc", "1..2", "1.0 beta", "9" * 5000, "１.０", "1.0\n2"])
def test_trm_08_text_that_is_not_a_version_gives_none(text: str) -> None:
    assert version_key("pypi", text) is None
    assert version_key("npm", text) is None


def _random_version(rng: random.Random) -> str:
    text = ".".join(str(rng.randint(0, 3)) for _ in range(rng.randint(1, 4)))
    if rng.random() < 0.1:
        text = f"{rng.randint(0, 2)}!{text}"
    if rng.random() < 0.3:
        text += rng.choice(["a1", "b2", "rc", ".alpha3", "-beta", "c1"])
    if rng.random() < 0.2:
        text += rng.choice([".post1", "-1", "r2"])
    if rng.random() < 0.2:
        text += rng.choice([".dev0", ".dev3"])
    return text


def test_trm_08_pip_versions_and_ranges_agree_with_the_packaging_library() -> None:
    """`packaging` is what pip uses. It is only a tool of the tests here, not a dependency."""
    rng = random.Random(8)  # noqa: S311 - repeatable test data
    compared = 0
    for _ in range(20_000):
        a, b = _random_version(rng), _random_version(rng)
        left, right = version_key("pypi", a), version_key("pypi", b)
        assert left is not None
        assert right is not None
        assert (left < right, left == right) == (Version(a) < Version(b), Version(a) == Version(b))
        spec = rng.choice(["==", "!=", ">=", "<=", "<", ">", "~="]) + b
        if spec[:2] in ("==", "!=") and rng.random() < 0.4:
            spec = f"{spec[:2]}{rng.randint(0, 3)}.{rng.randint(0, 3)}.*"
        try:
            want = SpecifierSet(spec).contains(a, prereleases=True)
        except InvalidSpecifier:
            continue
        spans = spans_of("pypi", spec)
        assert spans is not None, spec
        assert any(contains(s, left) for s in spans) == want, (a, spec)
        compared += 1
    assert compared > 15_000


@pytest.mark.parametrize(
    ("spec", "inside", "outside"),
    [  # the examples in the node-semver documentation
        ("^1.2.3", "1.2.3 1.9.9", "1.2.2 2.0.0 2.0.0-beta"),
        ("^0.2.3", "0.2.3 0.2.9", "0.3.0"),
        ("^0.0.3", "0.0.3", "0.0.4"),
        ("^1.2.3-beta.2", "1.2.3-beta.4 1.2.3 1.3.0", "1.2.3-beta.1 2.0.0"),
        ("^0.0", "0.0.9", "0.1.0"),
        ("^0.x", "0.9.0", "1.0.0"),
        ("~1.2.3", "1.2.3 1.2.9", "1.3.0"),
        ("~1.2", "1.2.0 1.2.9", "1.3.0"),
        ("~1", "1.0.0 1.9.0", "2.0.0"),
        ("1.2.x", "1.2.0", "1.3.0"),
        ("1.2.3 - 2.3", "1.2.3 2.3.9", "1.2.2 2.4.0"),
        (">=1.2.7 <1.3.0", "1.2.7 1.2.99", "1.2.6 1.3.0"),
        ("1.2.7 || >=1.2.9 <2.0.0", "1.2.7 1.2.9 1.4.6", "1.2.8 2.0.0"),
        (">= 1.2", "1.2.0 9.0.0", "1.1.9"),
        (">1.2", "1.3.0", "1.2.5"),
        ("<=1.2", "1.2.9", "1.3.0"),
        ("*", "0.0.1 99.0.0", ""),
        ("", "1.0.0", ""),
    ],
)
def test_trm_08_npm_ranges_mean_what_npm_says(spec: str, inside: str, outside: str) -> None:
    spans = spans_of("npm", spec)
    assert spans is not None

    def allowed(text: str) -> bool:
        key = version_key("npm", text)
        assert key is not None
        return any(contains(s, key) for s in spans)

    assert all(allowed(v) for v in inside.split())
    assert not any(allowed(v) for v in outside.split())


def test_trm_08_a_range_that_cannot_be_read_allows_anything_rather_than_nothing() -> None:
    assert spans_of("npm", "latest") is None
    assert spans_of("pypi", ">=what") is None
    anything = allowed_versions("npm", "latest")
    assert len(anything) == 1
    assert anything[0].low is None
    assert anything[0].high is None
    # a requirement that was cut off when stored may have said more
    assert allowed_versions("pypi", "x==1.0" + "," * 300)[0].low is None


def test_trm_08_spans_that_only_touch_do_not_overlap() -> None:
    below, above = spans_of("pypi", "<1.5"), spans_of("pypi", ">=1.5")
    assert below is not None
    assert above is not None
    assert overlap(below[0], above[0]) is None


def test_trm_08_only_a_full_version_is_exact_in_npm() -> None:
    assert exact_npm("1.2.3") == exact_npm("=1.2.3") == exact_npm("v1.2.3") == "1.2.3"
    assert [exact_npm(s) for s in ("1.2", "^1.2.3", "1.2.x", "*", "latest", "1.2.3 1.2.4")] == (
        [None] * 6
    )
