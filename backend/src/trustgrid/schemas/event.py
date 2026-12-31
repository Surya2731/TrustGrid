"""The common event schema (FND-08).

Every log source (identity provider, cloud audit, SaaS, endpoint, proxy, hypervisor, AI platform,
build, HR, help desk) is normalized into this one shape so rules, timelines and correlation work
across sources. Source-specific details go in ``attributes``; unknown top-level fields are rejected
so parser typos are caught early.
"""

from datetime import datetime
from enum import StrEnum
from functools import lru_cache
from ipaddress import ip_address
from typing import Any
from uuid import uuid4

from pydantic import Field, field_serializer, field_validator

from trustgrid.schemas.common import FrozenModel, to_utc


@lru_cache(maxsize=4096)  # addresses repeat a lot; a hostile file cannot grow this past 4096
def _normalized_ip(value: str) -> str | None:
    try:
        return str(ip_address(value))
    except ValueError:
        return None


class SourceType(StrEnum):
    IDP = "idp"
    CLOUD_AUDIT = "cloud_audit"
    SAAS_AUDIT = "saas_audit"
    ENDPOINT = "endpoint"
    PROXY = "proxy"
    HYPERVISOR = "hypervisor"
    AI_PLATFORM = "ai_platform"
    BUILD = "build"
    HR = "hr"
    HELPDESK = "helpdesk"


class Surface(StrEnum):
    IDENTITY = "identity"
    ENDPOINT = "endpoint"
    NETWORK = "network"
    CLOUD = "cloud"
    SAAS = "saas"
    EMAIL = "email"
    BROWSER = "browser"
    HYPERVISOR = "hypervisor"
    AI = "ai"
    BUILD = "build"
    HUMAN = "human"


class ActorType(StrEnum):
    HUMAN = "human"
    MACHINE = "machine"
    AI_AGENT = "ai_agent"
    UNKNOWN = "unknown"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class Actor(FrozenModel):
    id: str = Field(min_length=1)
    type: ActorType
    name: str = Field(min_length=1)


class Target(FrozenModel):
    type: str = Field(min_length=1)
    id: str = Field(min_length=1)


class Geo(FrozenModel):
    country: str | None = None
    city: str | None = None
    lat: float | None = Field(default=None, ge=-90, le=90)
    lon: float | None = Field(default=None, ge=-180, le=180)


class Event(FrozenModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    ts: datetime
    source_type: SourceType
    source_id: str = Field(min_length=1)
    surface: Surface
    actor: Actor
    action: str = Field(pattern=r"^[a-z][a-z0-9_]*$", max_length=64)
    target: Target | None = None
    outcome: Outcome
    src_ip: str | None = None
    device_id: str | None = None
    session_id: str | None = None
    geo: Geo | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)
    raw: str | dict[str, Any] | None = None
    synthetic: bool

    @field_validator("ts")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return to_utc(value)

    @field_validator("src_ip")
    @classmethod
    def _valid_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        found = _normalized_ip(value)
        if found is None:
            raise ValueError("not a valid IPv4 or IPv6 address")
        return found

    @field_serializer("ts")
    def _serialize_ts(self, value: datetime) -> str:
        return value.isoformat().replace("+00:00", "Z")
