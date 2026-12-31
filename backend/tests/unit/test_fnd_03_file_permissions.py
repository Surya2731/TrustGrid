"""FND-03 (manual-test weakness W2): database files are private to the owner."""

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import text

from trustgrid.db.session import create_db_engine

PROJECT = Path(__file__).resolve().parents[3]


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture(autouse=True)
def _open_umask() -> object:
    """Run with the common umask 022, the case that produced world-readable files."""
    previous = os.umask(0o022)
    yield
    os.umask(previous)


def test_w2_new_database_file_is_owner_only(tmp_path: Path) -> None:
    db = tmp_path / "data" / "app.db"
    engine = create_db_engine(f"sqlite:///{db}")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE t (x INTEGER)"))
        connection.execute(text("INSERT INTO t VALUES (1)"))
    assert _mode(db) == 0o600
    engine.dispose()


def test_w2_new_data_folder_is_owner_only(tmp_path: Path) -> None:
    db = tmp_path / "data" / "app.db"
    create_db_engine(f"sqlite:///{db}").dispose()
    assert _mode(db.parent) == 0o700


def test_w2_wal_side_files_are_owner_only(tmp_path: Path) -> None:
    db = tmp_path / "data" / "app.db"
    engine = create_db_engine(f"sqlite:///{db}")
    connection = engine.connect()  # keep it open so the -wal and -shm files exist
    connection.execute(text("CREATE TABLE t (x INTEGER)"))
    connection.commit()
    side_files = [Path(f"{db}-wal"), Path(f"{db}-shm")]
    assert any(p.exists() for p in side_files)
    for path in side_files:
        if path.exists():
            assert _mode(path) == 0o600, path.name
    connection.close()
    engine.dispose()


def test_w2_existing_world_readable_database_is_tightened(tmp_path: Path) -> None:
    db = tmp_path / "old.db"
    db.write_bytes(b"")
    db.chmod(0o644)
    create_db_engine(f"sqlite:///{db}").dispose()
    assert _mode(db) == 0o600


def test_w2_existing_folder_is_left_alone(tmp_path: Path) -> None:
    """The database may live in a shared folder (like /tmp); only folders we create are locked."""
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    create_db_engine(f"sqlite:///{shared}/app.db").dispose()
    assert _mode(shared) == 0o755


def test_w2_in_memory_database_still_works() -> None:
    engine = create_db_engine("sqlite://")
    with engine.connect() as connection:
        assert connection.execute(text("SELECT 1")).scalar() == 1
    engine.dispose()


@pytest.mark.skipif(shutil.which("make") is None, reason="make is not installed")
def test_w2_snapshot_target_creates_private_archives() -> None:
    dry = subprocess.run(  # noqa: S603
        [shutil.which("make") or "make", "-C", str(PROJECT), "--dry-run", "snapshot"],
        capture_output=True,
        text=True,
        check=False,
    )
    recipe = dry.stdout
    assert re.search(r"umask 077", recipe)
    assert re.search(r"chmod 700 backups", recipe)
