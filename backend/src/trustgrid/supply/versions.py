"""Compare versions the way pip and npm do, and work out what a requirement allows (TRM-08).

pip follows PEP 440 (epochs, pre, post, dev and local versions); npm follows semantic versioning
(prereleases, build metadata that does not count). Both become a key: a tuple that sorts in the
right order. A set of versions is a list of spans between two keys, so "could `requests>=2` end up
on a version below 2.31?" is the question whether two spans overlap.

Text that cannot be read gives None, never a guess: the caller treats it as "could be anything".
Written here because the `packaging` library is not one of our dependencies, and npm has none.
Pure code.
"""

import re
from collections.abc import Sequence
from functools import lru_cache
from math import inf
from typing import Any, Literal, NamedTuple

Ecosystem = Literal["pypi", "npm"]
Key = tuple[Any, ...]
MAX_VERSION = 64  # what the database keeps; it also keeps int() away from huge numbers
MAX_PIP_CLAUSES = 10  # each != makes one more span, so the work grows with the square
_MAX_CLAUSES = 50


class Span(NamedTuple):
    """The versions between two keys. None: no limit on that side."""

    low: Key | None
    low_in: bool
    high: Key | None
    high_in: bool


ANY = Span(None, True, None, True)


def overlap(a: Span, b: Span) -> Span | None:
    """The versions in both spans, or None."""
    low, low_in = a.low, a.low_in
    if b.low is not None and (low is None or b.low > low):
        low, low_in = b.low, b.low_in
    elif b.low == low:
        low_in = low_in and b.low_in
    high, high_in = a.high, a.high_in
    if b.high is not None and (high is None or b.high < high):
        high, high_in = b.high, b.high_in
    elif b.high == high:
        high_in = high_in and b.high_in
    if (
        low is not None
        and high is not None
        and (low > high or (low == high and not (low_in and high_in)))
    ):
        return None
    return Span(low, low_in, high, high_in)


def contains(span: Span, key: Key) -> bool:
    return overlap(span, Span(key, True, key, True)) is not None


def _both(left: Sequence[Span], right: Sequence[Span]) -> list[Span]:
    return [found for a in left for b in right if (found := overlap(a, b)) is not None]


# pip (PEP 440) ----------------------------------------------------------------------------------
_PEP440 = re.compile(
    r"v?(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)"
    r"(?:[-_.]?(?P<pre>alpha|beta|preview|pre|a|b|c|rc)[-_.]?(?P<pre_n>[0-9]*))?"
    r"(?:-(?P<post_dash>[0-9]+)|[-_.]?(?P<post>post|rev|r)[-_.]?(?P<post_n>[0-9]*))?"
    r"(?:[-_.]?(?P<dev>dev)[-_.]?(?P<dev_n>[0-9]*))?"
    r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?",
    re.ASCII,
)
_PRE = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}
_CLAUSE = re.compile(r"(~=|===|==|!=|<=|>=|<|>)\s*(\S+)", re.ASCII)
_NO_PRE = (1, "", 0)


def _pip_key(text: str) -> Key | None:
    """(epoch, release, pre, post, dev, local), as PEP 440 orders them."""
    found = _PEP440.fullmatch(text.strip().lower())
    if found is None:
        return None
    release = [int(part) for part in found["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()  # 1.0 and 1.0.0 are the same version
    post: float = -1
    if found["post_dash"] is not None:
        post = int(found["post_dash"])
    elif found["post"] is not None:
        post = int(found["post_n"] or 0)
    dev: float = int(found["dev_n"] or 0) if found["dev"] else inf
    if found["pre"]:
        pre: Key = (0, _PRE.get(found["pre"], found["pre"]), int(found["pre_n"] or 0))
    else:  # 1.0.dev1 comes before 1.0a1, but 1.0.post1.dev1 after 1.0
        pre = (-1, "", 0) if post == -1 and dev != inf else _NO_PRE
    local = tuple(
        (1, int(part), "") if part.isdigit() else (0, 0, part)
        for part in re.split(r"[-_.]", found["local"] or "")
        if part
    )
    return (int(found["epoch"] or 0), tuple(release), pre, post, dev, local)


def _before(epoch: int, release: Sequence[int]) -> Key:
    """The very first version that starts with these numbers: their .dev0."""
    numbers = list(release)
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return (epoch, tuple(numbers), (-1, "", 0), -1, 0, ())


def _pip_prefix(text: str) -> Span | None:
    """1.4.* : from the first 1.4 to just before the first 1.5."""
    found = re.fullmatch(r"v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)", text, re.ASCII)
    if found is None:
        return None
    epoch, release = int(found[1] or 0), [int(p) for p in found[2].split(".")]
    return Span(
        _before(epoch, release), True, _before(epoch, [*release[:-1], release[-1] + 1]), False
    )


def _pip_clause(operator: str, text: str) -> list[Span] | None:
    if operator in ("==", "!=") and text.endswith(".*"):
        prefix = _pip_prefix(text[:-2])
        if prefix is None:
            return None
        if operator == "==":
            return [prefix]
        return [Span(None, True, prefix.low, False), Span(prefix.high, True, None, True)]
    key = _pip_key(text)
    if key is None:
        return None
    if operator in ("==", "==="):
        return [Span(key, True, key, True)]
    if operator == "!=":
        return [Span(None, True, key, False), Span(key, False, None, True)]
    if operator == ">=":
        return [Span(key, True, None, True)]
    if operator == "<=":
        return [Span(None, True, key, True)]
    epoch, _release, pre, post, dev, _local = key
    if operator == "<":
        # "<2.0" does not mean 2.0's own prereleases, unless it names one
        if pre == _NO_PRE and dev == inf:
            key = (*key[:2], (-1, "", 0) if post == -1 else pre, post, 0, ())
        return [Span(None, True, key, False)]
    if operator == ">":
        # and ">1.4" does not mean 1.4.post1, unless it names a post release
        return [
            Span((*key[:3], inf, inf, ()) if post == -1 and dev == inf else key, False, None, True)
        ]
    # ~=1.4.2 is >=1.4.2 and ==1.4.*
    numbers = re.sub(r"^v?(?:[0-9]+!)?", "", text.lower())
    release = re.match(r"[0-9]+(?:\.[0-9]+)*", numbers, re.ASCII)
    parts = [int(p) for p in release[0].split(".")] if release else []
    if len(parts) < 2:
        return None
    prefix = Span(
        _before(epoch, parts[:-1]), True, _before(epoch, [*parts[:-2], parts[-2] + 1]), False
    )
    return _both([Span(key, True, None, True)], [prefix])


def pip_clauses(spec: str) -> list[tuple[str, str]] | None:
    """`>=1,<2` as (operator, version) pairs; None when it is not a version specifier."""
    text = spec.strip()
    if text.startswith("(") and text.endswith(")"):
        text = text[1:-1]
    pieces = [piece.strip() for piece in text.split(",") if piece.strip()]
    if len(pieces) > MAX_PIP_CLAUSES:
        return None
    clauses = []
    for piece in pieces:
        found = _CLAUSE.fullmatch(piece)
        if found is None or len(found[2]) > MAX_VERSION:
            return None
        clauses.append((found[1], found[2]))
    return clauses


def _pip_spans(spec: str) -> list[Span] | None:
    clauses = pip_clauses(spec)
    if clauses is None:
        return None
    spans = [ANY]
    for operator, text in clauses:
        allowed = _pip_clause(operator, text)
        if allowed is None:
            return None
        spans = _both(spans, allowed)
    return spans


# npm (semantic versioning) ----------------------------------------------------------------------
_SEMVER = re.compile(
    r"[v=\s]*(?P<major>[0-9]+)(?:\.(?P<minor>[0-9]+)(?:\.(?P<patch>[0-9]+)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)?)?",
    re.ASCII,
)
_PARTIAL = re.compile(
    r"(?P<op>>=|<=|>|<|=|~>|~|\^)?[v=]*(?P<major>[0-9]+|[xX*])"
    r"(?:\.(?P<minor>[0-9]+|[xX*])(?:\.(?P<patch>[0-9]+|[xX*])"
    r"(?P<tail>(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z.-]+)?))?)?",
    re.ASCII,
)
_EXACT = re.compile(
    r"[v=]*[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z.-]+)?",
    re.ASCII,
)
_RELEASE = (1,)  # a release comes after all of its prereleases


def _npm_key(text: str) -> Key | None:
    """(major, minor, patch, prerelease). Missing numbers are 0, as advisories write them."""
    found = _SEMVER.fullmatch(text.strip())
    if found is None:
        return None
    pre: Key = _RELEASE
    if found["pre"]:
        pre = (
            0,
            tuple(
                (0, int(part), "") if part.isdigit() else (1, 0, part)
                for part in found["pre"].split(".")
            ),
        )
    return (int(found["major"]), int(found["minor"] or 0), int(found["patch"] or 0), pre)


def _first(major: int, minor: int, patch: int) -> Key:
    """The lowest prerelease of a version (npm writes it 2.0.0-0): where the one before ends."""
    return (major, minor, patch, (0, ((0, 0, ""),)))


def _npm_term(term: str) -> Span | None:
    found = _PARTIAL.fullmatch(term)
    if found is None:
        return None
    operator = found["op"] or "="
    numbers: list[int] = []
    for name in ("major", "minor", "patch"):
        value = found[name]
        if value is None or not value.isdigit():
            break
        numbers.append(int(value))
    if not numbers:
        return ANY if operator not in ("<", ">") else None
    full = len(numbers) == 3
    major, minor, patch = (*numbers, 0, 0)[:3]
    key = _npm_key(f"{major}.{minor}.{patch}{found['tail'] or ''}") if full else None
    start: Key = key if key is not None else (major, minor, patch, _RELEASE)
    after = {1: _first(major + 1, 0, 0), 2: _first(major, minor + 1, 0)}
    if operator == ">=":
        return Span(start, True, None, True)
    if operator == ">":
        return (
            Span(start, False, None, True) if full else Span(after[len(numbers)], True, None, True)
        )
    if operator == "<":
        named = full and start[3] != _RELEASE
        return Span(None, True, start if named else _first(major, minor, patch), False)
    if operator == "<=":
        return (
            Span(None, True, start, True) if full else Span(None, True, after[len(numbers)], False)
        )
    if operator == "=":
        return (
            Span(start, True, start, True)
            if full
            else Span(start, True, after[len(numbers)], False)
        )
    if operator in ("~", "~>"):
        return Span(start, True, after[1] if len(numbers) == 1 else after[2], False)
    if major or len(numbers) == 1:  # ^: the first number that is not 0 may not change
        return Span(start, True, after[1], False)
    if minor or len(numbers) == 2:
        return Span(start, True, after[2], False)
    return Span(start, True, _first(0, 0, patch + 1), False)


def _npm_spans(spec: str) -> list[Span] | None:
    alternatives = spec.split("||")
    if len(alternatives) > _MAX_CLAUSES:
        return None
    spans: list[Span] = []
    for alternative in alternatives:
        words = alternative.split()
        if len(words) == 3 and words[1] == "-":  # "1.2 - 2.3"
            words = [f">={words[0]}", f"<={words[2]}"]
        terms: list[str] = []
        for word in words:  # ">= 1.2" is one term
            if terms and terms[-1] in (">", "<", ">=", "<=", "=", "~", "^", "~>"):
                terms[-1] += word
            else:
                terms.append(word)
        if len(terms) > _MAX_CLAUSES:
            return None
        allowed = [ANY]
        for term in terms:
            span = _npm_term(term)
            if span is None:
                return None
            allowed = _both(allowed, [span])
        spans.extend(allowed)
    return spans


# Both -------------------------------------------------------------------------------------------
@lru_cache(maxsize=65_536)
def version_key(ecosystem: str, text: str) -> Key | None:
    """Sorts as the ecosystem orders versions. None: not a version it knows."""
    if len(text) > MAX_VERSION:
        return None
    return _pip_key(text) if ecosystem == "pypi" else _npm_key(text)


@lru_cache(maxsize=65_536)
def spans_of(ecosystem: str, spec: str) -> list[Span] | None:
    """The versions a specifier allows. None: it cannot be read, so it could be any."""
    return _pip_spans(spec) if ecosystem == "pypi" else _npm_spans(spec)


def exact_npm(spec: str) -> str | None:
    """The version, when an npm requirement names exactly one."""
    text = spec.strip()
    return text.lstrip("v=") if _EXACT.fullmatch(text) else None


def is_exact(ecosystem: str, text: str) -> bool:
    """One version, not a range or part of one: 4.17 is a version for pip, but not for npm."""
    return version_key(ecosystem, text) is not None and (
        ecosystem == "pypi" or exact_npm(text) is not None
    )


def without_local(ecosystem: str, version: str) -> str:
    """2.1.0+cu118 is a build of 2.1.0 and has the same flaws."""
    return version.split("+", 1)[0] if ecosystem == "pypi" else version


def same_version(ecosystem: Ecosystem, left: str, right: str) -> bool:
    """1.0 is 1.0.0, and 2.1.0+cu118 is a build of 2.1.0. pip versions ignore case."""
    if left == right or (ecosystem == "pypi" and left.lower() == right.lower()):
        return True
    a = version_key(ecosystem, without_local(ecosystem, left))
    return a is not None and a == version_key(ecosystem, without_local(ecosystem, right))
