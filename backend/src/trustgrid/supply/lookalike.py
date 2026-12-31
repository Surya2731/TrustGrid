"""Package names that are one typing mistake away from a popular one (TRM-09). Pure code.

Somebody publishes `reqeusts` and waits for a typing mistake. So a name is reported when it is one
edit away from a popular name: a letter more, less or different, or two neighbours swapped.

Real packages are often that close to each other too (`preact` and `react`), so a name is left
alone when it is popular itself, when it is short (nearly every short name is one letter away from
another), and in npm when a publisher we know owns the scope: nobody else can publish under
`@babel/`. A real package that few people use can still be reported by mistake: about 1 in 100 of
the less popular PyPI names. So this is a question for a person and not a verdict.

What it does not find: two or more edits, words in another order, and `python-` or `-js` added.
"""

from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from trustgrid.supply.names import pip_name

_BUNDLED = Path(__file__).resolve().parent / "bundled"
_WATCHED = {"pypi": 2000, "npm": 3000}  # how many of the most popular names are worth imitating
_SHORTEST = 5
_LONGEST = 80  # nothing popular is longer, and the work grows with the length


def distance(left: str, right: str) -> int:
    """Edits from one text to the other; two swapped neighbours count as one (optimal string
    alignment)."""
    before: list[int] = []
    last = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        row = [i]
        for j, b in enumerate(right, 1):
            cost = min(last[j] + 1, row[j - 1] + 1, last[j - 1] + (a != b))
            if i > 1 and j > 1 and a == right[j - 2] and left[i - 2] == b:
                cost = min(cost, before[j - 2] + 1)
            row.append(cost)
        before, last = last, row
    return last[-1]


def _shorter(name: str) -> set[str]:
    """The name, and the name with each one of its letters left out. Two names that are one edit
    apart always have one of these in common, so nothing else needs to be compared."""
    return {name, *(name[:n] + name[n + 1 :] for n in range(len(name)))}


@lru_cache(maxsize=2)
def _names(ecosystem: str) -> tuple[str, ...]:
    if ecosystem not in _WATCHED:
        return ()
    text = (_BUNDLED / f"popular_{ecosystem}.txt").read_text(encoding="utf-8")
    return tuple(text.split())


@lru_cache(maxsize=2)
def known_names(ecosystem: str) -> frozenset[str]:
    """Names that are used a lot: real packages, however close they are to each other."""
    return frozenset(_names(ecosystem))


@lru_cache(maxsize=2)
def _known_scopes(ecosystem: str) -> frozenset[str]:
    return frozenset(n.split("/")[0] for n in _names(ecosystem) if n.startswith("@"))


@lru_cache(maxsize=2)
def _watched(ecosystem: str) -> dict[str, tuple[str, ...]]:
    found: dict[str, list[str]] = defaultdict(list)
    for name in _names(ecosystem)[: _WATCHED.get(ecosystem, 0)]:
        if len(name) >= _SHORTEST:
            for key in _shorter(name):
                found[key].append(name)
    return {key: tuple(names) for key, names in found.items()}


def nearest(ecosystem: str, name: str) -> str | None:
    """The popular name that is one edit away. It does not ask whether `name` is known itself."""
    if not _SHORTEST <= len(name) <= _LONGEST:
        return None
    index = _watched(ecosystem)
    near = {n for key in _shorter(name) for n in index.get(key, ())}
    close = [n for n in near if distance(name, n) == 1]
    return min(close, key=lambda n: (abs(len(n) - len(name)), n), default=None)


@lru_cache(maxsize=200_000)
def lookalike_of(ecosystem: str, name: str) -> str | None:
    """The popular name this one could be mistaken for, or None."""
    name = pip_name(name) if ecosystem == "pypi" else name.lower()
    if name in known_names(ecosystem):
        return None
    if name.startswith("@") and name.split("/")[0] in _known_scopes(ecosystem):
        return None
    return nearest(ecosystem, name)
