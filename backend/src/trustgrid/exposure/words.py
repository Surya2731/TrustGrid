"""Words people type into a cell when they have nothing to say, and names in any capitals."""

import re
import unicodedata

_NOTHING = {
    "", "na", "none", "null", "nil", "unknown", "tbd", "tba", "todo", "pending", "missing",
    "undefined", "noone", "nobody", "unassigned", "notassigned", "notprovided", "notavailable",
    "notapplicable", "notknown", "notspecified", "nonegiven", "notgiven", "notset",
    "noowner", "noneassigned", "unowned", "unknownowner", "vacant", "tbc",
}  # fmt: skip


def letters(value: str) -> str:
    """Only the letters and digits, in one way of writing them: "N/A" is "na"."""
    return re.sub(r"[\W_]+", "", unicodedata.normalize("NFKC", value).casefold())


def says_nothing(value: str) -> bool:
    """`N/A`, `-`, `unknown` and the like: the cell is as good as empty."""
    return letters(value) in _NOTHING


def same_key(value: str) -> str:
    """A reference or a device name as it is compared: CAND-9 and cand-9 are one."""
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())
