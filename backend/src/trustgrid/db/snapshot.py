"""Reading a long list in several queries as it was at one moment."""

from sqlalchemy import text
from sqlalchemy.orm import Session


def hold_still(session: Session) -> None:
    """From here until the next commit or rollback, this session sees the database as it is now,
    whatever others write. Without it, a row that moves between two pages is in the file twice or
    not at all. SQLite does this only when asked to; it is asked nothing when the connection is in
    a transaction already."""
    connection = session.connection()
    if connection.dialect.name != "sqlite":
        return
    driver = connection.connection.driver_connection
    if driver is not None and not driver.in_transaction:
        session.execute(text("BEGIN"))
