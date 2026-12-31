"""Where a collector's data comes from: a folder of files, or a vendor's read-only API (TEL-15).

A reader yields batches. The engine saves each batch and only then calls `done`, so a crash at any
point means a batch is read again, never lost; events already saved are recognised and skipped.
"""

import base64
import binascii
import gzip
import json
import os
import re
import time
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlencode

from trustgrid.collect.errors import CollectError
from trustgrid.collect.http import Fetch, HttpRequest, HttpResponse
from trustgrid.collect.pack import Pack, PackApi

SETTLE_SECONDS = 5  # a file changed more recently than this may still be being written
MAX_FILES_PER_RUN = 500
MAX_PAGES_PER_RUN = 200  # checked between days, so a day is always finished
MAX_PAGES_PER_DAY = 5000
ATTEMPTS = 4
MAX_WAIT_SECONDS = 60  # longer than this: stop, and come back when the vendor said
ENTRA_LOGIN = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
USER_AGENT = "TRUSTGRID-collector"


@dataclass(frozen=True)
class Batch:
    name: str  # a file name or a page number, for the logs
    data: bytes = field(default=b"", repr=False)
    checkpoint: datetime | None = None  # once this batch is saved, everything up to here is
    error: CollectError | None = None  # this batch could not be read; the others go on
    path: Path | None = None


class Reader(Protocol):
    more: bool  # there is more waiting than one run takes: run again soon

    def batches(self) -> Iterator[Batch]: ...
    def done(self, batch: Batch) -> None: ...


# Files ------------------------------------------------------------------------------------------
class Folder:
    """inbox: files to read. processed: files read. failed: files that could not be read."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.inbox, self.processed, self.failed = (
            root / name for name in ("inbox", "processed", "failed")
        )

    def prepare(self) -> None:
        for folder in (self.root, self.inbox, self.processed, self.failed):
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)

    def put(self, name: str, data: bytes) -> str:
        """Drop a file in the inbox, whole: it appears under its name only once written."""
        self.prepare()
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(name).name).strip("._") or "upload"
        final = self.inbox / f"{time.time_ns()}-{safe[-100:]}"
        partial = final.with_name(f".{final.name}.part")
        partial.write_bytes(data)
        # It is whole, so it need not settle. A minute to spare: clocks are stepped back at times.
        settled = time.time() - SETTLE_SECONDS - 60
        os.utime(partial, (settled, settled))
        partial.rename(final)
        return final.name

    def counts(self) -> tuple[int, int]:
        """Files waiting to be read, and files that could not be."""

        def visible(folder: Path) -> int:
            return sum(1 for p in folder.glob("*") if p.is_file() and p.name[0] != ".")

        return visible(self.inbox), visible(self.failed)

    def forget_older_than(self, moment: datetime) -> int:
        """Delete files that were read long ago: raw logs are personal data."""
        removed = 0
        for path in self.processed.glob("*"):
            if path.is_file() and path.stat().st_mtime < moment.timestamp():
                path.unlink(missing_ok=True)
                removed += 1
        return removed


class FolderReader:
    def __init__(self, folder: Folder, pack: Pack, max_bytes: int, now: datetime) -> None:
        self._folder = folder
        self._types = tuple(pack.file_types)
        self._max = max_bytes
        self._now = now
        self.more = False

    def _waiting(self) -> list[Path]:
        self._folder.prepare()
        settled = self._now.timestamp() - SETTLE_SECONDS
        found: list[tuple[float, str, Path]] = []
        for path in self._folder.inbox.iterdir():
            # a link could point at any file on this machine
            if path.name.startswith(".") or path.is_symlink() or not path.is_file():
                continue
            changed = path.stat().st_mtime
            if changed <= settled:
                found.append((changed, path.name, path))
        return [path for _, _, path in sorted(found)]

    def batches(self) -> Iterator[Batch]:
        waiting = self._waiting()
        self.more = len(waiting) > MAX_FILES_PER_RUN
        for path in waiting[:MAX_FILES_PER_RUN]:
            try:
                yield Batch(path.name, data=self._read(path), path=path)
            except CollectError as error:
                yield Batch(path.name, error=error, path=path)

    def _read(self, path: Path) -> bytes:
        name = path.name.lower()
        packed = name.endswith(".gz")
        if not name.removesuffix(".gz").endswith(self._types):
            raise CollectError(
                "file_type", "Not a kind of file this pack reads: " + ", ".join(self._types)
            )
        too_large = CollectError("too_large", "A file is larger than the limit")
        try:
            if path.stat().st_size > self._max:
                raise too_large
            if not packed:
                return path.read_bytes()
            with gzip.open(path) as unpacked:  # read in one bounded step: a small file can unpack
                data = unpacked.read(self._max + 1)  # to an enormous one
        except (OSError, EOFError, zlib.error):
            raise CollectError("unreadable", "A file could not be read") from None
        if len(data) > self._max:
            raise too_large
        return data

    def done(self, batch: Batch) -> None:
        if batch.path is None:  # pragma: no cover - every batch of this reader has a file
            return
        target = self._folder.failed if batch.error else self._folder.processed
        batch.path.replace(target / batch.path.name)
        os.utime(target / batch.path.name)  # kept for so long after it was read, not written


# Vendor API ------------------------------------------------------------------------------------
_NEXT = re.compile(r'<([^>]+)>\s*;[^,<]*?\brel="?next"?', re.IGNORECASE)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class ApiReader:
    """Pulls one day at a time, oldest first, so progress is kept even when a run is cut short."""

    def __init__(
        self,
        api: PackApi,
        settings: dict[str, str],
        credential: str,
        checkpoint: datetime | None,
        now: datetime,
        fetch: Fetch,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._api = api
        self._settings = settings
        self._credential = credential
        self._start = (
            checkpoint - timedelta(minutes=api.overlap_minutes)
            if checkpoint
            else now - timedelta(days=api.first_days)
        )
        self._now = now
        self._fetch = fetch
        self._sleep = sleep
        self._authorization: str | None = None
        self.more = False

    def done(self, batch: Batch) -> None:
        """Nothing to tidy: the engine keeps the checkpoint."""

    def batches(self) -> Iterator[Batch]:
        since, pages = self._start, 0
        while since < self._now:
            if pages >= MAX_PAGES_PER_RUN:
                self.more = True
                return
            until = min(since + timedelta(days=1), self._now)
            url: str | None = self._first_url(since, until)
            seen: set[str] = set()
            while url is not None:
                if url in seen or len(seen) >= MAX_PAGES_PER_DAY:
                    raise CollectError("endless_pages", "The vendor's pages do not come to an end")
                seen.add(url)
                body, following = self._page(url)
                pages += 1
                yield Batch(f"page {pages}", body, checkpoint=until if following is None else None)
                url = following
            since = until

    def _first_url(self, since: datetime, until: datetime) -> str:
        path_values = {k: quote(v, safe=".-") for k, v in self._settings.items()}
        url = self._api.url.format(**path_values)
        window = {"since": _iso(since), "until": _iso(until)}
        params = {k: v.format(**window) for k, v in self._api.params.items()}
        return f"{url}?{urlencode(params, quote_via=quote)}"

    def _page(self, url: str) -> tuple[bytes, str | None]:
        if not self._api.allows(url):
            raise CollectError("bad_address", "The address is not one of the vendor's own")
        response = self._send(
            HttpRequest(
                url,
                {
                    "Authorization": self._authorize(),
                    "Accept": "application/json",
                    "User-Agent": USER_AGENT,
                },
            )
        )
        granted = response.headers.get("x-oauth-scopes")
        if granted:
            self._refuse_write_access([s.strip() for s in granted.split(",") if s.strip()])
        try:
            document = json.loads(response.body)
        except (ValueError, RecursionError):
            document = None
        if self._api.next_field is None:
            if not isinstance(document, list):
                raise CollectError("bad_answer", "The vendor's answer is not a list of events")
            found = _NEXT.search(response.headers.get("link", ""))
            return response.body, found.group(1) if found else None
        if not isinstance(document, dict) or not isinstance(document.get("value"), list):
            raise CollectError("bad_answer", "The vendor's answer is not a list of events")
        following = document.get(self._api.next_field)
        return response.body, following if isinstance(following, str) else None

    def _authorize(self) -> str:
        if self._authorization is None:
            if self._api.auth == "ssws":
                self._authorization = f"SSWS {self._credential}"
            elif self._api.auth == "bearer":
                self._authorization = f"Bearer {self._credential}"
            else:
                self._authorization = f"Bearer {self._entra_token()}"
        return self._authorization

    def _entra_token(self) -> str:
        form = {
            "grant_type": "client_credentials",
            "client_id": self._settings["client_id"],
            "client_secret": self._credential,
            "scope": "https://graph.microsoft.com/.default",
        }
        response = self._send(
            HttpRequest(
                ENTRA_LOGIN.format(tenant=quote(self._settings["tenant_id"], safe="")),
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "application/json",
                    "User-Agent": USER_AGENT,
                },
                "POST",
                urlencode(form).encode(),
            )
        )
        try:
            found = json.loads(response.body)["access_token"]
        except (ValueError, KeyError, TypeError):
            found = None
        if not isinstance(found, str) or not found:
            raise CollectError("bad_answer", "Microsoft did not return an access token")
        self._refuse_write_access(_roles_in(found))
        return found

    def _refuse_write_access(self, granted: list[str]) -> None:
        """A collector must not hold the power to change anything, even if it never would."""
        excess = sorted(s for s in granted if not self._api.is_read_only(s))
        if excess:
            shown = ", ".join(re.sub(r"[^\w.:/-]", "?", s)[:60] for s in excess[:3])
            raise CollectError(
                "write_access",
                f"The credential can do more than read ({shown}). Use a read-only one",
            )

    def _send(self, request: HttpRequest) -> HttpResponse:
        """Send, and try again when trying again can help: a busy or broken vendor, or no
        connection. A refusal is final."""
        for attempt in range(1, ATTEMPTS + 1):
            wait: float = 2 ** (attempt - 1)
            try:
                response = self._fetch(request)
            except CollectError as error:
                if error.code != "unreachable" or attempt == ATTEMPTS:
                    raise
                self._sleep(wait)
                continue
            limited = response.status == 429 or (
                response.status == 403
                and ("retry-after" in response.headers or _none_left(response.headers))
            )
            if not limited and response.status < 500:
                _refuse(response.status)
                return response
            asked = self._asked_to_wait(response.headers)
            if limited and asked is not None:
                wait = asked
            if attempt == ATTEMPTS or wait > MAX_WAIT_SECONDS:
                if limited:
                    raise CollectError(
                        "rate_limited",
                        "The vendor asked us to slow down",
                        retry_after=int(wait),
                    )
                raise CollectError("vendor_error", "The vendor had an error of its own")
            self._sleep(wait)
        raise AssertionError("unreachable")  # pragma: no cover

    def _asked_to_wait(self, headers: dict[str, str]) -> float | None:
        after = headers.get("retry-after", "")
        if after.isdigit():
            return float(after)
        reset = headers.get("x-rate-limit-reset") or headers.get("x-ratelimit-reset") or ""
        if reset.isdigit():  # the moment it resets, in seconds since 1970
            return min(max(1.0, int(reset) - self._now.timestamp()), 86400.0)
        return None


def _none_left(headers: dict[str, str]) -> bool:
    return headers.get("x-ratelimit-remaining") == "0"


def _refuse(status: int) -> None:
    if 200 <= status < 300:
        return
    if status in (400, 401):
        raise CollectError("credential_refused", "The vendor refused the credential or settings")
    if status == 403:
        raise CollectError("not_allowed", "The credential is not allowed to read this log")
    if status == 404:
        raise CollectError("not_found", "The vendor does not know this address: check the settings")
    raise CollectError("bad_answer", f"The vendor answered with status {status}")


def _roles_in(token: str) -> list[str]:
    """The application permissions named in a Microsoft access token. Only used to refuse one with
    too much power, so the signature does not matter; unreadable means nothing to refuse."""
    try:
        middle = token.split(".")[1]
        claims: Any = json.loads(base64.urlsafe_b64decode(middle + "=" * (-len(middle) % 4)))
        roles = claims.get("roles", [])
    except (IndexError, ValueError, AttributeError, binascii.Error):
        return []
    return [r for r in roles if isinstance(r, str)] if isinstance(roles, list) else []
