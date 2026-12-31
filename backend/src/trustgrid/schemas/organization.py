"""An organization: the owner of a set of identities and their data (FND-15).

Platform staff work across organizations. A customer user belongs to exactly one organization and
can only ever see its data.
"""

from datetime import datetime
from uuid import uuid4

from pydantic import Field

from trustgrid.schemas.common import FrozenModel

# Everything that existed before organizations were introduced, and everything loaded without
# naming one, belongs here. The migration creates it.
DEFAULT_ORGANIZATION_ID = "00000000-0000-4000-8000-000000000001"
DEFAULT_ORGANIZATION_NAME = "Default"


class Organization(FrozenModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    name: str = Field(min_length=1, max_length=100)
    active: bool = True
    created_at: datetime | None = None
