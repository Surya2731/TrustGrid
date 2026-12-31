"""PLT-14: consistent database backup and verified restore (PostgreSQL and SQLite)."""

import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, inspect, select

from helpers import make_app
from pg_helpers import temporary_pg_database
from trustgrid.datagen.demo import DEMO_PASSWORD, load_everything
from trustgrid.db.backup import (
    BackupError,
    create_backup,
    restore_backup,
    verify_backup,
)
from trustgrid.db.backup import (
    main as backup_main,
)
from trustgrid.db.base import Base
from trustgrid.db.migrate import upgrade
from trustgrid.db.session import create_db_engine, make_session_factory, session_scope


def _seed_demo(db_url: str) -> None:
    upgrade(db_url)
    engine = create_db_engine(db_url)
    try:
        with session_scope(make_session_factory(engine)) as session:
            load_everything(session, datetime.now(UTC), seed=42, profile="small", scenario=None)
    finally:
        engine.dispose()


def _assert_same_rows_and_signin(source_url: str, restored_url: str) -> None:
    src = create_db_engine(source_url)
    dst = create_db_engine(restored_url)
    try:
        for table in Base.metadata.sorted_tables:
            with src.connect() as sc, dst.connect() as dc:
                assert dc.scalar(select(func.count()).select_from(table)) == sc.scalar(
                    select(func.count()).select_from(table)
                ), f"row count mismatch in {table.name}"
    finally:
        src.dispose()
        dst.dispose()

    app = make_app(db_url=restored_url)
    with TestClient(app) as client:
        res = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@demo.test", "password": DEMO_PASSWORD},
        )
        assert res.status_code == 200
        assert res.json()["access_token"]


def test_plt_14_t01_postgresql_backup_and_restore_preserves_demo_and_signin(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = tmp_path / "demo-pg.tgbackup"
    with (
        temporary_pg_database("plt14_src") as (_n1, src_url),
        temporary_pg_database("plt14_dst") as (_n2, dst_url),
    ):
        _seed_demo(src_url)
        assert backup_main(["create", "--out", str(archive), "--db-url", src_url]) == 0
        assert "backup created" in capsys.readouterr().out
        assert stat.S_IMODE(archive.stat().st_mode) == 0o600

        assert backup_main(["verify", "--in", str(archive)]) == 0
        assert "backup ok" in capsys.readouterr().out

        assert backup_main(["restore", "--in", str(archive), "--db-url", dst_url]) == 0
        assert "backup restored" in capsys.readouterr().out

        _assert_same_rows_and_signin(src_url, dst_url)

        # Restoring into a non-empty database is refused cleanly.
        with pytest.raises(BackupError, match="not empty"):
            restore_backup(archive, dst_url)


def test_plt_14_t01_sqlite_backup_and_restore_preserves_demo_and_signin(tmp_path: Path) -> None:
    src_url = f"sqlite:///{tmp_path / 'src.db'}"
    dst_url = f"sqlite:///{tmp_path / 'dst.db'}"
    archive = tmp_path / "demo-sqlite.tgbackup"

    _seed_demo(src_url)
    manifest = create_backup(src_url, archive)
    assert manifest.dialect == "sqlite"
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert verify_backup(archive) == manifest

    restore_backup(archive, dst_url)
    _assert_same_rows_and_signin(src_url, dst_url)


def test_plt_14_t02_truncated_or_damaged_backup_is_refused_and_changes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    src_url = f"sqlite:///{tmp_path / 'src.db'}"
    archive = tmp_path / "good.tgbackup"
    truncated = tmp_path / "truncated.tgbackup"

    upgrade(src_url)
    create_backup(src_url, archive)

    raw = archive.read_bytes()
    truncated.write_bytes(raw[: len(raw) // 2])

    # Refused on SQLite: target file is never created.
    target_sqlite = tmp_path / "untouched.db"
    assert (
        backup_main(["restore", "--in", str(truncated), "--db-url", f"sqlite:///{target_sqlite}"])
        == 1
    )
    assert "error:" in capsys.readouterr().err
    assert not target_sqlite.exists()

    # Refused on PostgreSQL: target database stays completely empty.
    with temporary_pg_database("plt14_bad") as (_name, pg_url):
        with pytest.raises(BackupError, match="damaged|incomplete"):
            restore_backup(truncated, pg_url)
        engine = create_db_engine(pg_url)
        try:
            assert inspect(engine).get_table_names() == []
        finally:
            engine.dispose()
