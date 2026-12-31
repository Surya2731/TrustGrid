"""Datasets and their purge (FND-11)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class DatasetSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["real", "synthetic"] = Field(description="Imported data, or generated demo data")
    source: str | None = Field(description="Source tag of a real dataset; null for generated data")
    identities: int
    imports: int
    events: int


class LiveChangesLeft(BaseModel):
    """What playbook runs changed in one real system and can no longer undo (RSP-10)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    system: str = Field(description="entra, okta or aws")
    tenant: str = Field(description="The tenant, domain or account there")
    connection: str | None = Field(description="Its name. None: it is no longer connected")
    changes: int = Field(description="How many, those included that nobody knows the outcome of")


class PurgeResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    purge_id: str
    kind: Literal["real", "synthetic"]
    source: str | None
    identities_deleted: int
    imports_deleted: int
    events_deleted: int
    purged_at: datetime
    live_changes_left: list[LiveChangesLeft] = Field(
        description="Changes in real systems that can no longer be undone here, because the purge "
        "erased whom they were about: put them back by hand where that is needed"
    )
