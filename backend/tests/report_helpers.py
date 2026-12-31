"""Checks of report files: is the Markdown clean, does the PDF open (RSP-09)."""

import re
from collections.abc import Awaitable, Callable
from itertools import pairwise
from typing import Any

from fastapi import FastAPI

_ITEM = re.compile(r"^( *)([-*+]|\d+[.)])( +)\S")
_HEADING = re.compile(r"^(#{1,6}) (\S.*)$")


def _outside_code(line: str) -> str:
    """Without escaped characters and what is in code, which a viewer shows as it is."""
    return re.sub(r"`[^`]*`", "x", re.sub(r"\\[!-/:-@\[-`{-~]", "x", line))


def lint_markdown(text: str) -> list[str]:
    """The default rules of markdownlint that a file without tables or code blocks can break.
    MD013, the length of a line, is left out: a message from a rule is one line."""
    found: list[str] = []
    lines = text.split("\n")
    levels: list[int] = []
    titles: dict[tuple[str, ...], int] = {}
    above: list[str] = []

    def say(rule: str, n: int, what: str) -> None:
        found.append(f"{rule} line {n + 1}: {what}")

    if not lines[0].startswith("# "):
        say("MD041", 0, "the first line is not the title")
    if not text.endswith("\n") or text.endswith("\n\n"):
        say("MD047", len(lines), "the file does not end with one line break")
    for n, line in enumerate(lines[:-1]):
        bare = _outside_code(line)
        if line != line.rstrip():
            say("MD009", n, "blanks at the end")
        if "\t" in line:
            say("MD010", n, "a tab")
        if not line and n and not lines[n - 1]:
            say("MD012", n, "two empty lines")
        if re.match(r"^#+[^# ]", line) or re.match(r"^#+  ", line) or re.match(r"^ +#+ ", line):
            say("MD018/019/023", n, "a heading that is not written as one")
        if match := _HEADING.match(line):
            level, title = len(match[1]), match[2]
            if levels and level > levels[-1] + 1:
                say("MD001", n, "a heading level was skipped")
            if level == 1 and 1 in levels:
                say("MD025", n, "a second title")
            if title[-1] in ".,;:!":
                say("MD026", n, "a heading that ends like a sentence")
            above = [*above[: level - 1], title]
            if tuple(above) in titles:
                say("MD024", n, "the same heading twice")
            titles[tuple(above)] = n
            levels.append(level)
            if (n and lines[n - 1]) or lines[n + 1]:
                say("MD022", n, "no empty line around a heading")
        item = _ITEM.match(line)
        if item:
            if item[2] != "-":
                say("MD004", n, "another list sign")
            if len(item[1]) not in (0, 2):
                say("MD007", n, "a list that is not indented by two")
            if item[3] != " ":
                say("MD030", n, "blanks after the list sign")
        after = lines[n + 1]
        if bool(item) != bool(_ITEM.match(after)) and line and after:
            say("MD032", n, "no empty line around a list")
        if line.startswith(">") and line != ">" and not re.match(r"^> \S", line):
            say("MD027", n, "blanks after the quote sign")
        if re.search(r"<[A-Za-z!/?]", bare):
            say("MD033", n, "HTML")
        if re.search(r"(?i)\b(?:https?|ftp)://|\bwww\.", bare) or re.search(r"\w@\w", bare):
            say("MD034", n, "a bare address")
        if re.fullmatch(r"\*\*[^*]+[^*.,;:!?]\*\*", line):
            say("MD036", n, "bold text in the place of a heading")
        if any(not part.strip() or part != part.strip() for part in bare.split("**")[1::2]):
            say("MD037", n, "blanks inside bold text")
        if bare.count("**") % 2 or "*" in bare.replace("**", ""):
            say("MD049", n, "emphasis that is never closed")
        if "`" in bare:
            say("MD038", n, "code that is never closed")
        if re.search(r"\]\(|!\[|\]\[", bare):
            say("MD042/045", n, "a link or a picture")
    return found


def headings(text: str) -> list[str]:
    return [m[2] for line in text.split("\n") if (m := _HEADING.match(line))]


def pdf_pages(data: bytes) -> int:
    """How many pages, after following the file's own table of contents as a reader does: from the
    end to the table, and from the table to every object."""
    assert data.startswith(b"%PDF-1.")
    assert data.rstrip().endswith(b"%%EOF")
    start = int(data[data.rindex(b"startxref") + 9 :].split()[0])
    table = data[start:]
    assert table.startswith(b"xref")
    first, count = (int(n) for n in table.split(b"\n")[1].split())
    assert first == 0
    entries = re.findall(rb"(\d{10}) (\d{5}) ([nf])", table)
    assert len(entries) == count
    places = [int(at) for at, _, kind in entries if kind == b"n"]
    assert len(set(places)) == len(places)
    objects = {}
    for at in places:
        head = re.match(rb"(\d+) 0 obj", data[at : at + 20])
        assert head is not None
        objects[int(head[1])] = data[at : data.index(b"endobj", at)]
    for a, b in pairwise(sorted(places)):
        assert b"endobj" in data[a:b]
    root = re.search(rb"/Root (\d+) 0 R", table)
    assert root is not None
    pages = re.search(rb"/Pages (\d+) 0 R", objects[int(root[1])])
    assert pages is not None
    tree = objects[int(pages[1])]
    kids = [int(n) for n in re.findall(rb"(\d+) 0 R", tree[tree.index(b"/Kids") :].split(b"]")[0])]
    assert all(re.search(rb"/Type\s*/Page\b", objects[k]) for k in kids)
    assert int(re.search(rb"/Count (\d+)", tree)[1]) == len(kids)  # type: ignore[index]
    return len(kids)


async def raw_get(
    app: FastAPI,
    who: dict[str, str],
    path: str,
    send: Callable[[Any], Awaitable[None]],
    query: str = "",
) -> None:
    """Ask as a server does, so that a test decides what the client does with the answer."""

    async def receive() -> Any:
        return {"type": "http.request", "body": b"", "more_body": False}

    headers = [(k.lower().encode(), v.encode()) for k, v in {"host": "testserver", **who}.items()]
    await app(
        {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}, "http_version": "1.1",
         "method": "GET", "path": path, "raw_path": path.encode(), "root_path": "",
         "scheme": "http", "query_string": query.encode(), "headers": headers,
         "client": ("127.0.0.1", 1), "server": ("testserver", 80), "state": {}},
        receive, send,
    )  # fmt: skip
