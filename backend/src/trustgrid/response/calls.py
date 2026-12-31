"""Calling an adapter under a time limit (RSP-01)."""

import threading
from collections.abc import Callable
from typing import Any

from trustgrid.response.adapters import State


class TimedOutError(Exception):
    """The adapter did not answer in time."""


def call(work: Callable[[], State], seconds: float) -> State:
    """What `work` returns, or its error, or TimedOutError. A thread cannot be stopped from
    outside: one that hangs is left behind, and what it returns later is thrown away. A simulated
    adapter changes nothing itself, so nothing has happened then."""
    answer: list[Any] = []
    errors: list[BaseException] = []

    def run() -> None:
        try:
            answer.append(work())
        except BaseException as error:  # noqa: BLE001 - raised again below, in the caller
            errors.append(error)

    thread = threading.Thread(target=run, name="playbook-step", daemon=True)
    thread.start()
    thread.join(max(seconds, 0.001))
    if thread.is_alive():
        raise TimedOutError
    if errors:
        raise errors[0]
    if not answer or not isinstance(answer[0], dict):
        raise TypeError("an adapter returns the state after its action")
    return answer[0]
