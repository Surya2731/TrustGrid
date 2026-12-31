"""What people write on incidents and alerts (RSP-06). Pure code.

Such a note cannot be taken back: it is in the activity, in reports and in exports. So it is
refused when it holds a password, a code or a key, by the same check as the notes on second-channel
checks (RSP-08) and in the same words.
"""

import unicodedata
from collections.abc import Iterator

from trustgrid.core.errors import InvalidRequestError
from trustgrid.verification.secrets import READ_CHARS, holds_a_secret

# What two pieces share, at least and at most: more than the longest thing the check looks for.
_SHARED, _SHARED_MOST = 500, 900


def _pieces(text: str) -> Iterator[str]:
    """The check reads a limited length and a note can be longer, so it is given in pieces. They
    are cut between words: half of a long ticket number can look like a code."""
    text = " ".join(unicodedata.normalize("NFKC", text).split())
    start = 0
    while len(text) - start > READ_CHARS:
        end = start + READ_CHARS
        gap = text.rfind(" ", end - _SHARED, end)
        end = gap if gap > 0 else end
        yield text[start:end]
        gap = text.rfind(" ", end - _SHARED_MOST, end - _SHARED)
        start = gap + 1 if gap > 0 else end - _SHARED
    yield text[start:]


def without_secrets(text: str, what: str) -> str:
    """`text`, or an error that calls it `what` and does not repeat it."""
    if any(holds_a_secret(piece) for piece in _pieces(text)):
        raise InvalidRequestError(
            f"{what} looks like it holds a password, a one-time code or a key. Write how the "
            "person was checked, not what they told you. Nothing was saved"
        )
    return text
