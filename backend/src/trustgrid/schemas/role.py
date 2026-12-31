"""A role held by an identity, with an optional expiry (IDN-05)."""

from datetime import datetime
from uuid import uuid4

from pydantic import Field, field_validator

from trustgrid.schemas.common import FrozenModel, to_utc


class RoleGrant(FrozenModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    identity_id: str = Field(min_length=1, max_length=36)
    role: str = Field(min_length=1, max_length=255)
    scope: str = Field(
        default="",
        max_length=255,
        description="What it applies to; empty if the source does not say",
    )
    granted_at: datetime | None = None
    expires_at: datetime | None = Field(
        default=None, description="When the role ends; none means it never does"
    )
    last_used: datetime | None = None
    usage_known: bool = Field(
        default=False,
        description="True when the source reports use; then no last_used means never used",
    )
    synthetic: bool = False

    @field_validator("granted_at", "expires_at", "last_used")
    @classmethod
    def _to_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else to_utc(value)
