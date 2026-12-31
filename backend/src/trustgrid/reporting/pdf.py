"""A report as PDF (RSP-09). Text from logs is escaped, so it is never read as markup."""

import re
import threading
from collections.abc import Iterable
from functools import cache
from io import BytesIO
from typing import Any

# Used only to escape plain text for reportlab Paragraph markup, never to parse XML.
from xml.sax.saxutils import escape  # nosec B406

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate

from trustgrid.reporting.document import Document, Heading, Item, one_line

_INK, _MUTED, _ACCENT = colors.HexColor("#1b2430"), colors.HexColor("#5b6675"), "#1f5fa8"
_LONG_WORD = re.compile(r"(\S{80})(?=\S)")  # characters; about a line
_one_at_a_time = threading.Lock()  # the fonts are shared, and a long report takes much memory


@cache
def _letters() -> frozenset[int]:
    """Load the fonts that come with the library. Returns the characters they can show."""
    regular = TTFont("Report", "Vera.ttf")
    bold = TTFont("Report-Bold", "VeraBd.ttf")
    for font in (regular, bold):
        pdfmetrics.registerFont(font)
    pdfmetrics.registerFontFamily("Report", "Report", "Report-Bold", "Report", "Report-Bold")
    return frozenset(regular.face.charToGlyph) & frozenset(bold.face.charToGlyph)


def shown(text: str) -> str:
    """A character that the font does not have is named instead of leaving a gap: with a letter
    that only looks like another one, that is what a reader has to know."""
    known = _letters()
    return "".join(c if ord(c) in known else f"[U+{ord(c):04X}]" for c in one_line(text))


def _markup(text: str) -> str:
    """Ready for the library. A word that is longer than a line has to be broken somewhere; doing
    it here saves the library from trying every place, which takes seconds for a long one."""
    return escape(_LONG_WORD.sub(r"\1 ", shown(text)))


def _styles() -> dict[str, ParagraphStyle]:
    text = ParagraphStyle("text", fontName="Report", fontSize=9, leading=13, textColor=_INK,
                          spaceAfter=4)  # fmt: skip

    def like(name: str, **changes: Any) -> ParagraphStyle:
        return ParagraphStyle(name, parent=text, **changes)

    title = {"fontName": "Report-Bold", "keepWithNext": 1}
    return {
        "text": text,
        "title": like("title", fontSize=17, leading=22, spaceAfter=8, **title),
        "section": like("section", fontSize=12.5, leading=17, spaceBefore=12, spaceAfter=5,
                        textColor=colors.HexColor(_ACCENT), **title),
        "heading": like("heading", fontSize=10, leading=14, spaceBefore=6, **title),
        "warning": like("warning", backColor=colors.HexColor("#fff4d6"), borderPadding=5,
                        spaceBefore=4, spaceAfter=10),
        "item": like("item", leftIndent=12, bulletIndent=2, spaceAfter=3),
        "more": like("more", leftIndent=26, bulletIndent=16, spaceAfter=2),
    }  # fmt: skip


def _item(item: Item, styles: dict[str, ParagraphStyle]) -> Iterable[Paragraph]:
    lead = f"<b>{_markup(item.lead)}</b> " if item.lead else ""
    text = _markup(item.text) if item.text or not item.lead else ""
    yield Paragraph(f"{lead}{text}", styles["item"], bulletText="•")
    for line in item.more:
        yield Paragraph(_markup(line), styles["more"], bulletText="–")


def _story(document: Document) -> list[Paragraph]:
    styles = _styles()
    story = [Paragraph(_markup(document.title), styles["title"])]
    for w in document.warnings:
        story.append(Paragraph(f"<b>{_markup(w.lead)}</b> {_markup(w.text)}", styles["warning"]))
    for fact in document.facts:
        story += _item(fact, styles)
    for section in document.sections:
        story.append(Paragraph(_markup(section.title), styles["section"]))
        for block in section.blocks:
            if isinstance(block, Heading):
                story.append(Paragraph(_markup(block.text), styles["heading"]))
            elif isinstance(block, str):
                story.append(Paragraph(_markup(block), styles["text"]))
            else:
                for item in block:
                    story += _item(item, styles)
    return story


def to_pdf(document: Document) -> bytes:
    def footer(canvas: Any, page: Any) -> None:
        canvas.saveState()
        canvas.setFont("Report", 7.5)
        canvas.setFillColor(_MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"TRUSTGRID  {shown(document.title)}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {page.page}")
        canvas.restoreState()

    with _one_at_a_time:
        _letters()
        out = BytesIO()
        SimpleDocTemplate(
            out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=17 * mm,
            bottomMargin=18 * mm, title=shown(document.title), author="TRUSTGRID", lang="en",
        ).build(_story(document), onFirstPage=footer, onLaterPages=footer)  # fmt: skip
        return out.getvalue()
