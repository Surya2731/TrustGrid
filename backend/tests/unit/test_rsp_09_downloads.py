"""RSP-09, UI-11: only a few heavy files at a time, and a place that is always given back."""

import asyncio
import io
from types import SimpleNamespace
from typing import Any

import pytest

from trustgrid.api.downloads import FileResponseOnce, Slots, TooBusyError


def by(user: str, organization: str | None = None) -> Any:
    return SimpleNamespace(user=SimpleNamespace(id=user, organization_id=organization))


def slots() -> Slots:
    return Slots("files", total=3, each=2, wait_seconds=7)


def test_one_organization_cannot_take_every_place() -> None:
    few = slots()
    with few.take(by("ann", "a")), few.take(by("bob", "a")):
        with pytest.raises(TooBusyError) as refused, few.take(by("cat", "a")):
            pass
        assert refused.value.status_code == 503
        assert refused.value.headers == {"Retry-After": "7"}
        with few.take(by("dan", "b")):
            with pytest.raises(TooBusyError), few.take(by("eve")):  # full for everybody now
                pass
            assert few.in_use == 3  # a refusal neither takes a place nor gives one back
        with few.take(by("eve")):
            assert few.in_use == 3
    assert few.in_use == 0


def test_a_place_comes_back_after_an_error() -> None:
    few = slots()
    for _ in range(4):
        with pytest.raises(RuntimeError), few.take(by("ann")):
            raise RuntimeError
    assert few.in_use == 0


async def _never() -> Any:
    await asyncio.Event().wait()


@pytest.mark.parametrize("way", ["sent", "gone_while_sending", "gone_while_waiting"])
def test_the_file_is_closed_however_it_ends(way: str) -> None:
    file = io.BytesIO(b"x" * 200_000)
    answer = FileResponseOnce(file, media_type="text/csv", headers={})
    sent: list[Any] = []

    async def send(message: Any) -> None:
        if message.get("body") and way == "gone_while_sending":
            raise OSError
        if message.get("body") and way == "gone_while_waiting":
            await _never()  # a client that reads nothing, until it is known to be gone
        sent.append(message)

    async def receive() -> Any:
        if way == "gone_while_waiting":
            await asyncio.sleep(0.05)
            return {"type": "http.disconnect"}
        return await _never()

    async def run() -> None:
        version = "2.3" if way == "gone_while_waiting" else "2.4"
        await answer({"type": "http", "asgi": {"spec_version": version}}, receive, send)

    if way == "gone_while_sending":
        with pytest.raises(Exception):  # noqa: B017, PT011 - the server's own way of saying so
            asyncio.run(run())
    else:
        asyncio.run(run())
    if way == "sent":
        assert sum(len(m.get("body", b"")) for m in sent) == 200_000
    assert file.closed
