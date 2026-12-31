"""What can go wrong between us and a real system. The words are shown to people and stored, so they
are always our own: never an answer, an address or a credential.

What matters most is whether the change was made. `UnknownError` is the only one that leaves it
open.
"""

from trustgrid.response.adapters import ActionError

WRONG = "Something went wrong here: see the server log"  # for what nobody expected


class LiveError(ActionError):
    """It did not work, and nothing was changed."""


class LeftAloneError(LiveError):
    """The last look before the change found a reason not to make it."""


class BusyError(LiveError):
    """The system asked us to slow down, for longer than there is time."""


class NotYetError(LiveError):
    """A change that was clearly not made, and can be asked for again after `wait` seconds. The
    thing can be another by then, so whoever asks again reads it first."""

    def __init__(self, text: str, wait: float) -> None:
        super().__init__(text)
        self.wait = wait


class UnreachableError(LiveError):
    """No connection, so nothing was sent. Trying again is safe."""


class UnknownError(LiveError):
    """The request was sent and no usable answer came: it may have been done, or may still be."""
