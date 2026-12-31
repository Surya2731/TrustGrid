"""Alembic environment. Online migrations only (they run against a real database)."""

from alembic import context

import trustgrid.db.models  # noqa: F401  (registers the tables on Base.metadata)
from trustgrid.db.base import Base
from trustgrid.db.session import create_db_engine

config = context.config
url = config.get_main_option("sqlalchemy.url")

if context.is_offline_mode() or url is None:
    raise RuntimeError("Migrations need a database URL and a live connection.")

engine = create_db_engine(url)
try:
    with engine.connect() as connection:
        context.configure(
            connection=connection, target_metadata=Base.metadata, render_as_batch=True
        )
        with context.begin_transaction():
            context.run_migrations()
finally:
    engine.dispose()
