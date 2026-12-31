"""Collector packs (TEL-16): everything needed to connect one kind of log, in one folder.

A pack is `packs/<id>/pack.yaml` with a `sample.*` file beside it. It names the parser, how the
logs can arrive (files, or a read-only vendor API), what to fill in, how to get the data out of the
vendor's product, and how often to expect events. A new source that has a parser needs only a new
folder here, no code.

The API part is a description, not code: an https address whose host must be one of the vendor's
own, so an organization that fills in the settings cannot point the collector anywhere else.
"""

import re
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import Field, field_validator, model_validator

from trustgrid.ingest.logs import PARSERS, parse_logs
from trustgrid.ingest.normalize import Rejected, normalize
from trustgrid.schemas.collector import Transport
from trustgrid.schemas.common import FrozenModel
from trustgrid.schemas.event import Event, SourceType
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID

PACKS_DIR = Path(__file__).resolve().parent / "packs"
SAMPLE_EVENTS = 20


class PackSetting(FrozenModel):
    """One thing to fill in. Not for credentials: those are stored encrypted, separately."""

    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")
    label: str
    example: str
    pattern: str
    help: str | None = None

    def accepts(self, value: str) -> bool:
        return re.fullmatch(self.pattern, value) is not None


class PackApi(FrozenModel):
    url: str
    hosts: list[str] = Field(min_length=1)  # "graph.microsoft.com" or "*.okta.com"
    auth: Literal["ssws", "bearer", "entra"]
    credential_label: str
    credential_help: str
    settings: list[PackSetting] = []
    params: dict[str, str]
    paging: Literal["link_header", "next_field"]
    next_field: str | None = None
    scopes: list[str] = Field(min_length=1)  # what to grant: the least that works
    read_only_scope: str  # a pattern: a granted scope that does not match can change things
    # Vendors add events late. Each pull starts this much before the last one ended; events
    # already saved are recognised and skipped.
    overlap_minutes: int = Field(ge=0, le=1440)
    first_days: int = Field(default=7, ge=1, le=90)

    @model_validator(mode="after")
    def _is_coherent(self) -> "PackApi":
        if not self.url.startswith("https://"):
            raise ValueError("the url must be https")
        if (self.paging == "next_field") != (self.next_field is not None):
            raise ValueError("next_field goes with paging: next_field")
        bad = [s for s in self.scopes if not self.is_read_only(s)]
        if bad:
            raise ValueError(f"a pack may only ask for read-only scopes, not {bad}")
        return self

    def is_read_only(self, scope: str) -> bool:
        return re.fullmatch(self.read_only_scope, scope) is not None

    def allows(self, url: str) -> bool:
        """Is this an https address on one of the vendor's own hosts?"""
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return False
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or parts.username or parts.password or port not in (None, 443):
            return False
        return any(
            host.endswith(allowed[1:]) and "." not in host[: -len(allowed[1:])]
            if allowed.startswith("*.")
            else host == allowed
            for allowed in self.hosts
        )


class Pack(FrozenModel):
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{1,31}$")
    version: str
    name: str
    vendor: str
    summary: str
    parser: str
    collects: list[str] = Field(min_length=1)
    how_to_export: list[str] = Field(min_length=1)
    file_types: list[str] = [".json", ".ndjson", ".jsonl", ".log", ".txt"]
    interval_minutes: int = Field(default=15, ge=5, le=1440)
    silent_after_hours: int = Field(default=24, ge=1)
    max_lag_minutes: int = Field(default=240, ge=1)
    api: PackApi | None = None

    @field_validator("parser")
    @classmethod
    def _parser_exists(cls, value: str) -> str:
        if value not in PARSERS:
            raise ValueError(f"no log parser named {value!r}")
        return value

    @property
    def source_type(self) -> SourceType:
        return PARSERS[self.parser].source_type

    @property
    def transports(self) -> list[Transport]:
        return [Transport.FOLDER, *([Transport.API] if self.api else [])]


@lru_cache(maxsize=1)
def packs() -> dict[str, Pack]:
    """The packs that ship with the product, by id. A bad one stops the app, not a customer."""
    found: dict[str, Pack] = {}
    for file in sorted(PACKS_DIR.glob("*/pack.yaml")):
        pack = Pack.model_validate(yaml.safe_load(file.read_text(encoding="utf-8")))
        if pack.id != file.parent.name:
            raise ValueError(f"{file}: the folder must be named after the pack ({pack.id})")
        found[pack.id] = pack
    return found


def sample_of(pack: Pack) -> bytes:
    return next((PACKS_DIR / pack.id).glob("sample.*")).read_bytes()


def preview(pack: Pack, now: datetime | None = None) -> tuple[list[Event], int]:
    """The pack's sample as events, exactly as a real log would become them, and how many records
    were refused. Nothing is stored."""
    events: list[Event] = []
    parsed = parse_logs(pack.parser, sample_of(pack))
    refused = len(parsed.errors)
    for record in parsed.records:
        outcome = normalize(
            record,
            parser=pack.parser,
            source_id="sample",
            organization_id=DEFAULT_ORGANIZATION_ID,
            now=now or datetime.now(UTC),
            zone=UTC,
            synthetic=True,
        )
        if isinstance(outcome, Rejected):
            refused += 1
        else:
            events.append(outcome)
    return events[:SAMPLE_EVENTS], refused
