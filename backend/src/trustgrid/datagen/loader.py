"""Store a generated dataset in the database."""

from sqlalchemy.orm import Session

from trustgrid.datagen.generator import Dataset
from trustgrid.db.repositories import EventRepository, GrantRepository, IdentityRepository


def load_into_database(session: Session, dataset: Dataset) -> None:
    """Add the dataset's identities, their permission grants and events. The caller commits.

    Loading the same dataset twice raises a conflict (identities are unique per source and id), so
    demo data is never silently duplicated.
    """
    identities = IdentityRepository(session)
    for identity in dataset.identities:
        identities.add(identity)
    session.flush()  # the grants refer to the identities
    GrantRepository(session).add_many(dataset.grants)
    EventRepository(session).add_many(dataset.events)
