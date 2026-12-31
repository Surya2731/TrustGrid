"""Defuse spreadsheet formulas (CSV injection).

A cell that starts with =, +, - or @ (or a tab or carriage return) is run as a formula when the
text is later opened in a spreadsheet. We store it with a leading apostrophe, the standard
defence, so exports are safe. Plain numbers such as -5 or 3.14 are not formulas and stay
as they are.
"""

import re

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
_PLAIN_NUMBER = re.compile(r"^[+-]?\d+(\.\d+)?$")


def neutralize(value: str) -> tuple[str, bool]:
    """Return (safe text, whether it was changed)."""
    if value.startswith(_FORMULA_START) and not _PLAIN_NUMBER.match(value):
        return "'" + value, True
    return value, False
