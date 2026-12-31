"""A credential (key, token, certificate or password) of an identity (IDN-06).

Only facts about the credential are held, never its secret: an identifier, when it was issued or
last rotated, when it was last used, whether it is active.
"""

from datetime import datetime
from typing import Literal
from uuid import uuid4

from pydantic import Field, field_validator

from trustgrid.schemas.common import FrozenModel, to_utc

CredentialType = Literal[
    "password", "access_key", "api_key", "token", "certificate", "ssh_key", "other"
]
CREDENTIAL_TYPES: tuple[str, ...] = (
    "password", "access_key", "api_key", "token", "certificate", "ssh_key", "other",
)  # fmt: skip


class Credential(FrozenModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    identity_id: str = Field(min_length=1, max_length=36)
    credential_id: str = Field(
        min_length=1, max_length=128, description="The source's identifier of the credential"
    )
    type: CredentialType = "other"
    issued_at: datetime | None = Field(
        default=None, description="When it was created or last rotated"
    )
    last_used: datetime | None = None
    usage_known: bool = Field(
        default=False,
        description="True when the source reports use; then no last_used means never used",
    )
    active: bool = True
    fingerprint: str | None = Field(
        default=None,
        max_length=128,
        pattern=r"^[0-9a-f]{32,128}$",
        description="Lower-case hex hash of the secret (never the secret), to find reuse",
    )
    environment: str | None = Field(
        default=None, max_length=32, description="production, or another environment"
    )
    synthetic: bool = False

    @field_validator("issued_at", "last_used")
    @classmethod
    def _to_utc(cls, value: datetime | None) -> datetime | None:
        return None if value is None else to_utc(value)
