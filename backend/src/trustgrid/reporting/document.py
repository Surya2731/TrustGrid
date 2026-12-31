"""What a report is made of. Pure code.

Every text here is plain: it may come from a log and so from an attacker. markdown.py and pdf.py
escape it, each in its own way, and nobody writes markup into it.
"""

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class Item:
    """One line of a list: a few words that stand out, the text, and lines below it."""

    text: str
    lead: str = ""
    more: tuple[str, ...] = ()


@dataclass(frozen=True)
class Heading:
    text: str


Block = str | Heading | list[Item]  # a paragraph, a heading inside a section, or a list


@dataclass(frozen=True)
class Section:
    title: str
    blocks: Sequence[Block]


@dataclass(frozen=True)
class Document:
    title: str
    warnings: Sequence[Item]
    facts: Sequence[Item]
    sections: Sequence[Section]


def one_line(text: str) -> str:
    """Without line breaks and characters that do not show or that turn text around."""
    line = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return line or "(nothing that can be shown)"
