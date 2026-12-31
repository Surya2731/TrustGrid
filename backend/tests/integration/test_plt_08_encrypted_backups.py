"""PLT-08: Encrypted automatic backups, key-rotation restore, retention, and automated tests."""

import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app
from pg_helpers import pg_available, temporary_pg_database
from trustgrid.crypto.envelope import BINARY_MAGIC
from trustgrid.crypto.manager import KeyManager
from trustgrid.db.backup import (
    BackupError,
    create_backup,
    is_encrypted_backup,
    restore_backup,
    verify_backup,
    verify_restore,
)
from trustgrid.db.backup_service import BACKUP_JOB_KIND, backup_folder, is_backup_due
from trustgrid.db.job_repository import JobRepository
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import UserRecord
from trustgrid.db.session import create_db_engine, make_session_factory
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role
from trustgrid.worker.runner import Worker

API = "/api/v1"


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_plt_08_t01_encrypted_backup_hides_plaintext_and_detects_tampering(tmp_path: Path) -> None:
    """PLT-08-T01: Encrypted backup hides plaintext, rejects bad key/tamper, and restores clean."""
    src_db = tmp_path / "src.db"
    db_url = f"sqlite:///{src_db}"
    app = make_app(db_url=db_url, data_dir=tmp_path / "data")
    add_user(app, email="secret-canary@corp.test", role=Role.ADMIN)

    key_v1 = (1, os.urandom(32))
    wrong_key = {1: os.urandom(32)}
    archive = tmp_path / "db.tgbackup.enc"

    manifest = create_backup(db_url, archive, encryption_key=key_v1)
    assert manifest.encrypted is True
    assert manifest.key_version == 1
    assert is_encrypted_backup(archive) is True
    assert (archive.stat().st_mode & 0o777) == 0o600

    raw = archive.read_bytes()
    assert raw.startswith(BINARY_MAGIC)
    assert b"SQLite format 3" not in raw
    assert b"secret-canary@corp.test" not in raw
    assert b"manifest.json" not in raw

    # Refuses missing key and wrong key.
    with pytest.raises(BackupError, match="encrypted"):
        verify_backup(archive)
    with pytest.raises(BackupError, match="decryption failed"):
        verify_backup(archive, decryption_keys=wrong_key)

    # Refuses 1-byte ciphertext tampering.
    tampered = tmp_path / "tampered.tgbackup.enc"
    bad = bytearray(raw)
    bad[-1] ^= 0xFF
    tampered.write_bytes(bytes(bad))
    with pytest.raises(BackupError, match="decryption failed"):
        verify_backup(tampered, decryption_keys={1: key_v1[1]})

    # Verifies and restores cleanly into a fresh DB.
    verified = verify_backup(archive, decryption_keys={1: key_v1[1]})
    assert verified.encrypted is True
    assert verified.key_version == 1

    restored_db = tmp_path / "restored.db"
    restore_backup(archive, f"sqlite:///{restored_db}", decryption_keys={1: key_v1[1]})
    restored_app = make_app(db_url=f"sqlite:///{restored_db}", data_dir=tmp_path / "data2")
    with restored_app.state.session_factory() as session:
        emails = {u.email for u in session.query(UserRecord).all()}
    assert "secret-canary@corp.test" in emails


def test_plt_08_t02_backup_restores_after_backups_key_rotation(tmp_path: Path) -> None:
    """PLT-08-T02: Backup encrypted with backups DEK v1 still passes test-restore after rotation."""
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'rot.db'}",
        data_dir=tmp_path / "data",
        backup_dir=tmp_path / "backups",
    )
    with TestClient(app) as client:
        add_user(app, email="admin@bkp.test", role=Role.ADMIN)
        add_user(app, email="analyst@bkp.test", role=Role.ANALYST)
        admin = _login(client, "admin@bkp.test")
        analyst = _login(client, "analyst@bkp.test")

        # Analyst cannot list or trigger backups.
        assert client.get(f"{API}/backups", headers=analyst).status_code == 403
        assert client.post(f"{API}/backups/run", json={}, headers=analyst).status_code == 403

        # Backup #1 created under backups DEK v1 with automatic restore test.
        r1 = client.post(
            f"{API}/backups/run",
            json={"encrypt": True, "test_restore": True},
            headers=admin,
        )
        assert r1.status_code == 200, r1.text
        b1 = r1.json()
        assert b1["encrypted"] is True
        assert b1["key_version"] == 1
        assert b1["restore_tested"] is True
        assert b1["restore_status"] == "passed"
        assert "/" not in b1["archive_name"]  # basename only; no host path leaked

        # Rotate backups DEK -> v2.
        rot = client.post(
            f"{API}/keys/rotate",
            json={"purpose": "backups", "reencrypt": False},
            headers=admin,
        )
        assert rot.status_code == 200, rot.text
        assert rot.json()["new_version"] == 2

        # Re-testing restore of Backup #1 (encrypted with v1) still passes after rotation!
        retest = client.post(f"{API}/backups/{b1['id']}/test-restore", headers=admin)
        assert retest.status_code == 200, retest.text
        assert retest.json()["restore_status"] == "passed"

        # Backup #2 uses backups DEK v2.
        r2 = client.post(
            f"{API}/backups/run",
            json={"encrypt": True, "test_restore": True},
            headers=admin,
        )
        assert r2.status_code == 200, r2.text
        assert r2.json()["key_version"] == 2
        assert r2.json()["restore_status"] == "passed"

        # List shows both backups and audit log recorded creation & restore checks.
        listed = client.get(f"{API}/backups", headers=admin).json()
        assert len(listed["items"]) == 2
        audit = client.get(f"{API}/audit", params={"page_size": 50}, headers=admin).json()
        actions = {row["action"] for row in audit["items"]}
        assert "backup.created" in actions
        assert "backup.restore_tested" in actions


def test_plt_08_t03_retention_pruning_and_schedule_worker_job(tmp_path: Path) -> None:
    """PLT-08-T03: Retention prunes old archives, schedule check works, worker runs backup_run."""
    bdir = tmp_path / "backups"
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'sched.db'}",
        data_dir=tmp_path / "data",
        backup_dir=bdir,
        backup_keep_count=2,
        backup_schedule_hours=24,
    )
    add_user(app, email="admin@sched.test", role=Role.ADMIN)

    with app.state.session_factory() as session:
        assert is_backup_due(session, app.state.settings, datetime.now(UTC)) is True

    # Enqueue 3 backup_run jobs and execute them with the out-of-process Worker.
    worker = Worker(app.state.session_factory, app.state.settings)
    for idx in range(3):
        with app.state.session_factory() as session:
            scope_session(session, DEFAULT_ORGANIZATION_ID)
            JobRepository(session).enqueue(
                BACKUP_JOB_KIND,
                {"encrypt": True, "test_restore": True, "actor_email": "worker@sched.test"},
                idempotency_key=f"bkp-{idx}",
            )
            session.commit()
        done = worker.run_once()
        assert done is not None
        assert done.status == "done"
        assert done.result is not None
        assert done.result["restore_status"] == "passed"
        time.sleep(0.02)

    # Retention keeps only the latest 2 archive files on disk.
    on_disk = list(backup_folder(app.state.settings).glob("*.tgbackup*"))
    assert len(on_disk) == 2

    # Schedule check: not due immediately, due 25 hours later.
    now = datetime.now(UTC)
    with app.state.session_factory() as session:
        assert is_backup_due(session, app.state.settings, now) is False
        assert is_backup_due(session, app.state.settings, now + timedelta(hours=25)) is True


@pytest.mark.skipif(not pg_available(), reason="PostgreSQL is not reachable")
def test_plt_08_t04_postgresql_encrypted_backup_and_automated_test_restore(tmp_path: Path) -> None:
    """PLT-08-T04: Real PostgreSQL 17 encrypted backup + throwaway DB restore test & cleanup."""
    with temporary_pg_database() as (_name, pg_url):
        upgrade(pg_url)
        engine = create_db_engine(pg_url)
        sf = make_session_factory(engine)
        app = make_app(db_url=pg_url, data_dir=tmp_path / "pgdata", backup_dir=tmp_path / "pgbkp")
        try:
            add_user(app, email="pg-admin@corp.test", role=Role.ADMIN)
            with sf() as session:
                scope_session(session, None)
                mgr = KeyManager(app.state.settings)
                mgr.ensure_active_key(session, "backups", created_by="pg-admin@corp.test")
                active_ver, keys = mgr.unwrap_all(session, "backups")
                active = (active_ver, keys[active_ver])
                session.commit()

            archive = tmp_path / "pg.tgbackup.enc"
            manifest = create_backup(pg_url, archive, encryption_key=active)
            assert manifest.encrypted is True
            assert manifest.dialect == "postgresql"
            assert b"pg-admin@corp.test" not in archive.read_bytes()

            restored = verify_restore(archive, decryption_keys=keys, pg_admin_url=pg_url)
            assert restored.dialect == "postgresql"
            assert restored.row_counts["users"] >= 1
        finally:
            engine.dispose()
