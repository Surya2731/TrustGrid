"""The identity model: one human, machine, AI agent or shadow account (IDN-01 extends this)."""

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import Field, field_validator, model_validator

from trustgrid.schemas.common import FrozenModel, to_utc


class IdentityClass(StrEnum):
    HUMAN = "human"
    MACHINE = "machine"
    AI_AGENT = "ai_agent"
    SHADOW = "shadow"


class Identity(FrozenModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    source: str = Field(min_length=1, max_length=64)
    external_id: str = Field(min_length=1, max_length=255)
    name: str = Field(min_length=1, max_length=255)
    identity_class: IdentityClass | None = None
    enabled: bool = True
    last_login: datetime | None = None
    account_created: datetime | None = Field(
        default=None, description="When the source system created the account"
    )
    owner: str | None = None
    class_source: Literal["source", "rule"] | None = Field(
        default=None,
        description="source: the source system states the class; rule: our classifier decided",
    )
    class_rule: str | None = Field(default=None, max_length=48)
    class_reason: str | None = Field(default=None, max_length=255)
    raw_attributes: dict[str, Any] = Field(default_factory=dict)
    synthetic: bool
    created_at: datetime | None = None
    updated_at: datetime | None = None

    @model_validator(mode="before")
    @classmethod
    def _a_stated_class_is_marked_as_stated(cls, data: Any) -> Any:
        """A class given with no explanation came from the source system."""
        if isinstance(data, dict) and data.get("identity_class") and not data.get("class_source"):
            return {**data, "class_source": "source"}
        return data

    @field_validator("last_login", "account_created", "created_at", "updated_at")
    @classmethod
    def _to_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else to_utc(value)
