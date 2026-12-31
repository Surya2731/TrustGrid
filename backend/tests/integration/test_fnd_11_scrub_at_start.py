"""A clean-up of the database's log that had to wait is done by the running app (FND-11)."""

import time
from pathlib import Path

from fastapi.testclient import TestClient

from trustgrid.api.app import create_app
from trustgrid.core.config import Settings
from trustgrid.db.base import Base
from trustgrid.db.session import create_db_engine


def test_what_was_left_in_the_log_is_emptied_after_a_start(tmp_path: Path) -> None:
    path = tmp_path / "trustgrid.db"
    url = f"sqlite:///{path}"
    engine = create_db_engine(url)
    Base.metadata.create_all(engine)
    log = path.with_name(path.name + "-wal")
    reader = engine.connect()  # keeps the log alive, as a server that was killed would leave it
    try:
        assert log.stat().st_size > 0
        settings = Settings(
            _env_file=None,
            db_url=url,
            jwt_secret="a-secret-of-this-test-0123456789abcdef",
            collect_scheduler=False,
        )
        with TestClient(create_app(settings)):
            until = time.monotonic() + 10
            while log.stat().st_size > 0 and time.monotonic() < until:
                time.sleep(0.05)
            assert log.stat().st_size == 0
    finally:
        reader.close()
        engine.dispose()
