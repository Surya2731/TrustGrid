"""Pieces shared by the schema models."""

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict


class FrozenModel(BaseModel):
    """Immutable, strict base: unknown fields are rejected and values cannot be changed."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


def to_utc(value: datetime) -> datetime:
    """Convert an aware datetime to UTC. Naive datetimes are ambiguous, so they are refused."""
    if value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone offset")
    return value.astimezone(UTC)
