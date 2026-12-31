"""TEL-05: a small text must not keep the YAML reader busy. POST /rules/validate reads what a
signed-in person sends, so a slow one would hold a server thread."""

import time
from collections.abc import Callable
from pathlib import Path

import pytest

from trustgrid.detect.loader import MAX_RULE_BYTES, load_rule_text

BUILTIN = Path(__file__).parent.parent.parent / "src" / "trustgrid" / "detect" / "builtin"
# CPU seconds of this thread, so a busy machine does not matter much. An honest rule takes about
# a hundredth; before the limits, 3 KB of brackets took fifteen.
MOST = 3.0
RULE = """id: T-1
name: T
description: {description}
severity: low
type: threshold
match: {{action: login}}
group_by: actor.id
threshold: 1
window: 5m
"""


def seconds(text: str) -> float:
    before = time.thread_time()
    load_rule_text(text)
    return time.thread_time() - before


def _fill(part: str, head: str = "", tail: str = "") -> Callable[[int], str]:
    return lambda n: head + part * ((n - len(head) - len(tail)) // len(part)) + tail


def _stairs(part: str) -> Callable[[int], str]:
    return lambda n: "".join(" " * i + part + "\n" for i in range(int((2 * n) ** 0.5) - 4))


SHAPES: dict[str, Callable[[int], str]] = {
    "open brackets": _fill("["),
    "open braces": _fill("{"),
    "closed brackets": lambda n: "[" * (n // 2) + "]" * (n // 2),
    "mixed brackets": _fill("[{a: "),
    "brackets after an apostrophe": _fill("[", "x: it's\ny: "),
    "brackets after a quote in plain text": _fill("[", 'x: a "b\ny: '),
    "brackets after a comment sign in a word": _fill("[", "x: a#b\ny: "),
    "a bracket on every line": _fill("[\n"),
    "dashes": _fill("- "),
    "question marks": _fill("? "),
    "deep indentation": _stairs("a:"),
    "deep lists": _stairs("-"),
    "a long key": _fill("a", tail=": 1"),
    "a long word": _fill("a"),
    "many words": _fill("a "),
    "a long anchor": _fill("a", "x: &", " 1"),
    "many anchors": _fill("&a b,", "x: [", "]"),
    "many aliases": _fill("*a,", "x: [&a b,", "]"),
    "many tags": _fill("!!str a,", "x: [", "]"),
    "a flat list": _fill("a,", "x: [", "]"),
    "a list of lists": _fill("[],", "x: [", "]"),
    "a list of pairs": _fill("a: b,", "x: [", "]"),
    "short lists in lists": _fill("- - - a\n"),
    "one key many times": _fill("a: 1\n"),
    "merge keys": _fill("{a: 1},", "<<: [", "]"),
    "an open quote": _fill("a", 'x: "'),
    "escapes": _fill("\\x41", 'x: "', '"'),
    "a folded text": _fill("  a\n\n", "x: >\n"),
    "comments": _fill("#\n"),
    "empty lines": _fill("\n"),
    "documents": _fill("---\n"),
    "a long number": _fill("9", "threshold: "),
    "a number in base 60": _fill("1:", "threshold: ", "1"),
    "a long duration": _fill("9", "type: threshold\nwindow: ", "m"),
    "unknown settings": lambda n: "type: threshold\n" + "".join(
        f"k{i:04d}: 1\n" for i in range((n - 20) // 9)
    ),
    "wrong conditions": _fill("{a: 1},", "type: threshold\nmatch: [", "]"),
    "wrong steps": _fill("{},", "type: sequence\nsteps: [", "]"),
    "many fields": lambda n: "type: threshold\nmatch: {" + "".join(
        f"b{i:04d}: 1," for i in range((n - 40) // 9)
    ) + "}",
}  # fmt: skip


@pytest.mark.parametrize("shape", SHAPES)
def test_tel_05_no_text_keeps_the_reader_busy(shape: str) -> None:
    text = SHAPES[shape](MAX_RULE_BYTES)

    assert MAX_RULE_BYTES * 0.9 < len(text.encode()) <= MAX_RULE_BYTES
    assert seconds(text) < MOST


@pytest.mark.parametrize("text", ["[" * 3000, "- " * 3000, "x: it's\ny: " + "[" * 3000])
def test_tel_05_too_many_levels_are_refused_with_a_reason(text: str) -> None:
    result = load_rule_text(text)

    (error,) = result.errors
    assert "levels" in error.message
    assert error.line == text.count("\n") + 1


def test_tel_05_the_shipped_rules_are_far_from_the_limits() -> None:
    for file in BUILTIN.glob("*.yaml"):
        text = file.read_text()
        assert load_rule_text(text).loaded, file.name
        assert len(text.encode()) < MAX_RULE_BYTES / 4, file.name


@pytest.mark.parametrize(
    "description",
    [
        "'" + "[" * 100 + "'",
        '"' + "{[" * 100 + '"',
        "looks for " + "[" * 100 + " in a name",
        ">\n  it's a [ and a { \n  " + "[" * 100,
        "text  # " + "[" * 100,
        '"- - - - - - - - - - - - - - - - - - - - - - - - - - -"',
    ],
)
def test_tel_05_brackets_in_text_and_comments_are_not_levels(description: str) -> None:
    result = load_rule_text(RULE.format(description=description))

    assert result.loaded, result.errors


def test_tel_05_text_that_is_not_unicode_is_refused_without_an_error() -> None:
    assert load_rule_text("id: \ud800").errors
    assert load_rule_text("a" * (MAX_RULE_BYTES + 1)).errors[0].message.startswith("a rule file is")


def test_tel_05_many_problems_are_counted_and_not_all_listed() -> None:
    result = load_rule_text(SHAPES["unknown settings"](MAX_RULE_BYTES))

    assert len(result.errors) == 51
    assert "more problems" in result.errors[-1].message
