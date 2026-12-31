"""Text that people type in and other people read."""

from trustgrid.core.errors import InvalidRequestError


def readable(value: str, what: str, *, lines: bool = False) -> str:
    """`value` without the blanks around it. Refused when nothing is left, or when it holds
    characters nobody can see, such as those that turn the reading direction around. The message
    never repeats the text."""
    text = value.strip()
    if not text or not all(c.isprintable() or (lines and c in "\n\t") for c in text):
        raise InvalidRequestError(f"{what} is empty or holds characters that cannot be shown")
    return text
