"""A report as Markdown (RSP-09). Text from logs cannot make a heading, a link or HTML."""

import re

from trustgrid.reporting.document import Document, Heading, Item, one_line
from trustgrid.trustmap.revocation import safe_markdown

# Viewers turn a bare address into a link to write to it, whatever is escaped. Not inside code.
_ADDRESS = re.compile(r"([A-Za-z0-9._+-]+(?:@[A-Za-z0-9._-]*[A-Za-z0-9_-])+)")


def plain(text: str) -> str:
    """Any text, to be read as it is."""
    out = []
    for n, piece in enumerate(_ADDRESS.split(one_line(text))):
        if n % 2:
            out.append(f"`{piece}`")
        elif piece.strip():
            before = " " if piece[0] == " " else ""
            after = " " if piece[-1] == " " else ""
            out.append(f"{before}{safe_markdown(piece)}{after}")
        else:
            out.append(piece)
    return "".join(out)


def _item(item: Item) -> list[str]:
    parts = [f"**{plain(item.lead)}**"] if item.lead else []
    if item.text or not item.lead:
        parts.append(plain(item.text))
    return [f"- {' '.join(parts)}", *(f"  - {plain(line)}" for line in item.more)]


def to_markdown(document: Document) -> str:
    lines = [f"# {plain(document.title)}", ""]
    if document.warnings:
        quoted = [f"> **{plain(w.lead)}** {plain(w.text)}" for w in document.warnings]
        lines += ["\n>\n".join(quoted), ""]
    for fact in document.facts:
        lines += _item(fact)
    lines.append("")
    for section in document.sections:
        lines += [f"## {plain(section.title)}", ""]
        for block in section.blocks:
            if isinstance(block, Heading):
                lines += [f"### {plain(block.text)}", ""]
            elif isinstance(block, str):
                lines += [plain(block), ""]
            else:
                for item in block:
                    lines += _item(item)
                lines.append("")
    return "\n".join(lines).rstrip() + "\n"
