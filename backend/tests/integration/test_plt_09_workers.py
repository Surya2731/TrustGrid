"""PLT-09: out-of-process background workers — exclusive claiming, crash recovery, API flow."""

import json
import os
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from helpers import GOOD_PASSWORD, TEST_SECRET, add_user, make_app
from pg_helpers import temporary_pg_database
from trustgrid.core.config import Settings
from trustgrid.db.job_repository import JobRepository
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import EventRecord
from trustgrid.db.session import create_db_engine, make_session_factory
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role
from trustgrid.worker.handlers import (
    HandlerRegistry,
    JobContext,
    default_registry,
    stage_job_file,
)
from trustgrid.worker.runner import Worker

API = "/api/v1"


def _okta_ndjson(count: int, *, prefix: str = "evt") -> bytes:
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
    lines = []
    for i in range(count):
        ts = (base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.append(
            json.dumps(
                {
                    "uuid": f"{prefix}-{i}",
                    "published": ts,
                    "eventType": "user.session.start",
                    "actor": {"id": f"u-{i % 50}", "alternateId": f"user{i % 50}@acme.test"},
                    "outcome": {"result": "SUCCESS"},
                    "client": {"ipAddress": f"10.0.{(i // 250) % 250}.{i % 250}"},
                }
            )
        )
    return ("\n".join(lines) + "\n").encode()


def _settings_for(db_url: str, data_dir: Path) -> Settings:
    return Settings(
        env="test",
        db_url=db_url,
        jwt_secret=TEST_SECRET,
        data_dir=data_dir,
        collect_scheduler=False,
    )


def _run_two_worker_race(db_url: str, data_dir: Path) -> None:
    upgrade(db_url)
    settings = _settings_for(db_url, data_dir)
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    with factory() as session:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        job, created = JobRepository(session).enqueue("count_once", {"token": "single"})
        session.commit()
        assert created

    executions: list[str] = []
    lock = threading.Lock()

    def _handler(ctx: JobContext) -> dict[str, str]:
        time.sleep(0.05)
        with lock:
            executions.append(ctx.worker_id)
        return {"ran_by": ctx.worker_id}

    registry = HandlerRegistry({"count_once": _handler})
    barrier = threading.Barrier(2)
    results: list[object] = []

    def _run_worker(name: str) -> None:
        worker = Worker(factory, settings, worker_id=name, registry=registry)
        barrier.wait()
        results.append(worker.run_once())

    threads = [
        threading.Thread(target=_run_worker, args=("worker-a",)),
        threading.Thread(target=_run_worker, args=("worker-b",)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
        assert not t.is_alive()

    assert len(executions) == 1, f"Expected exactly 1 execution, got {executions}"
    assert sum(1 for r in results if r is not None) == 1

    with factory() as session:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        stored = JobRepository(session).get(job.id)
        assert stored is not None
        assert stored.status == "done"
        assert stored.attempts == 1
        assert stored.result == {"ran_by": executions[0]}

    engine.dispose()


def test_plt_09_t01_two_workers_no_double_execution_postgresql(tmp_path: Path) -> None:
    """PLT-09-T01: Start two workers and enqueue one job -> only one worker runs it (PG)."""
    with temporary_pg_database("plt09_t01") as (_name, db_url):
        _run_two_worker_race(db_url, tmp_path / "pg_data")


def test_plt_09_t01_two_workers_no_double_execution_sqlite(tmp_path: Path) -> None:
    """PLT-09-T01: Start two workers and enqueue one job -> only one worker runs it (SQLite)."""
    db_url = f"sqlite:///{tmp_path / 'jobs.db'}"
    _run_two_worker_race(db_url, tmp_path / "sqlite_data")


def _run_killed_worker_recovery(db_url: str, data_dir: Path) -> None:
    upgrade(db_url)
    settings = _settings_for(db_url, data_dir)
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    total_events = 1000
    payload_bytes = _okta_ndjson(total_events, prefix="crash")

    with factory() as session:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        staged = stage_job_file(settings, "crash-job-1", payload_bytes)
        job, _ = JobRepository(session).enqueue(
            "event_ingest",
            {
                "file_path": str(staged),
                "parser": "okta",
                "source_id": "okta-crash",
                "time_zone": "UTC",
                "batch_size": 200,
                "cleanup_file": True,
            },
            job_id="crash-job-1",
            max_attempts=3,
        )
        session.commit()

    # Spawn a real OS process that simulates a hard kill (SIGKILL / os._exit) after 2 chunks.
    crash_script = """
import os
from datetime import UTC, datetime
from pathlib import Path
from trustgrid.core.config import Settings
from trustgrid.db.session import create_db_engine, make_session_factory
from trustgrid.worker.handlers import HandlerRegistry, JobContext, handle_event_ingest
from trustgrid.worker.runner import Worker

settings = Settings()
engine = create_db_engine(settings.db_url)
factory = make_session_factory(engine)
def crashing_ingest(ctx: JobContext):
    chunks = 0

    def renew_and_crash() -> bool:
        nonlocal chunks
        chunks += 1
        ctx.renew_lease()
        if chunks >= 2:
            os._exit(137)
        return True
    wrapped = JobContext(
        session_factory=ctx.session_factory,
        settings=ctx.settings,
        worker_id=ctx.worker_id,
        job=ctx.job,
        renew_lease=renew_and_crash,
        batch_size=ctx.batch_size,
    )
    return handle_event_ingest(wrapped)

worker = Worker(
    factory,
    settings,
    worker_id="doomed-worker",
    lease_seconds=10,
    registry=HandlerRegistry({"event_ingest": crashing_ingest}),
)
worker.run_once(now=datetime.now(UTC))
"""
    env = {
        **os.environ,
        "TRUSTGRID_ENV": "test",
        "TRUSTGRID_DB_URL": db_url,
        "TRUSTGRID_JWT_SECRET": TEST_SECRET,
        "TRUSTGRID_DATA_DIR": str(data_dir),
        "TRUSTGRID_COLLECT_SCHEDULER": "false",
    }
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", crash_script],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 137, (
        f"Expected simulated crash 137, got {proc.returncode}: {proc.stderr}"
    )

    # Verify partial progress was committed and staged file is still intact for retry.
    with factory() as session:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        partial_count = session.scalar(select(func.count()).select_from(EventRecord)) or 0
        mid_job = JobRepository(session).get(job.id)
        assert partial_count == 400
        assert mid_job is not None
        assert mid_job.status == "running"
        assert mid_job.attempts == 1
        assert staged.exists()

    # Second worker reclaims after lease expires and finishes cleanly with zero duplicates.
    after_lease = datetime.now(UTC) + timedelta(seconds=60)
    recovery_worker = Worker(
        factory,
        settings,
        worker_id="recovery-worker",
        lease_seconds=30,
        registry=default_registry(),
    )
    finished = recovery_worker.run_once(now=after_lease)
    assert finished is not None
    assert finished.status == "done"
    assert finished.attempts == 2
    assert finished.result is not None
    assert finished.result["received"] == total_events
    assert finished.result["accepted"] == 600
    assert finished.result["duplicates"] == 400
    assert not staged.exists()

    with factory() as session:
        scope_session(session, DEFAULT_ORGANIZATION_ID)
        final_count = session.scalar(select(func.count()).select_from(EventRecord)) or 0
        distinct_ids = session.scalar(select(func.count(func.distinct(EventRecord.id)))) or 0
        assert final_count == total_events
        assert distinct_ids == total_events

    engine.dispose()


def test_plt_09_t02_worker_killed_halfway_retries_without_duplicates_postgresql(
    tmp_path: Path,
) -> None:
    """PLT-09-T02: Kill a worker halfway through ingestion -> retried with no duplicates (PG)."""
    with temporary_pg_database("plt09_t02") as (_name, db_url):
        _run_killed_worker_recovery(db_url, tmp_path / "pg_data")


def test_plt_09_t02_worker_killed_halfway_retries_without_duplicates_sqlite(
    tmp_path: Path,
) -> None:
    """PLT-09-T02: Kill a worker halfway -> retried cleanly with no duplicates (SQLite)."""
    db_url = f"sqlite:///{tmp_path / 'crash.db'}"
    _run_killed_worker_recovery(db_url, tmp_path / "sqlite_data")


def test_plt_09_api_enqueue_idempotency_and_cli_worker(tmp_path: Path) -> None:
    """End-to-end API enqueue, idempotency key deduplication, tenant isolation, and CLI worker."""
    db_url = f"sqlite:///{tmp_path / 'api_jobs.db'}"
    data_dir = tmp_path / "data"
    upgrade(db_url)
    app = make_app(db_url=db_url, data_dir=data_dir, worker_mode="external")

    with TestClient(app) as client:
        add_user(app, email="admin@acme.test", role=Role.ADMIN)
        admin_tok = client.post(
            f"{API}/auth/login", json={"email": "admin@acme.test", "password": GOOD_PASSWORD}
        ).json()["access_token"]
        admin = {"Authorization": f"Bearer {admin_tok}"}

        org_a = client.post(f"{API}/organizations", json={"name": "Org A"}, headers=admin).json()[
            "id"
        ]
        org_b = client.post(f"{API}/organizations", json={"name": "Org B"}, headers=admin).json()[
            "id"
        ]

        body = _okta_ndjson(50, prefix="cli")
        r1 = client.post(
            f"{API}/jobs/events-ingest",
            params={"parser": "okta", "source_id": "okta-a", "idempotency_key": "batch-1"},
            content=body,
            headers={**admin, "X-Organization": org_a, "Content-Type": "application/x-ndjson"},
        )
        assert r1.status_code == 202, r1.text
        job1 = r1.json()
        assert job1["status"] == "queued"

        # Same idempotency_key returns the same job without duplicating.
        r2 = client.post(
            f"{API}/jobs/events-ingest",
            params={"parser": "okta", "source_id": "okta-a", "idempotency_key": "batch-1"},
            content=body,
            headers={**admin, "X-Organization": org_a, "Content-Type": "application/x-ndjson"},
        )
        assert r2.status_code == 202
        assert r2.json()["id"] == job1["id"]

        # Tenant isolation: Org B cannot read Org A's job.
        other = client.get(f"{API}/jobs/{job1['id']}", headers={**admin, "X-Organization": org_b})
        assert other.status_code == 404

        # Run the actual CLI worker (`python -m trustgrid.worker --once --no-schedule`).
        env = {
            **os.environ,
            "TRUSTGRID_ENV": "test",
            "TRUSTGRID_DB_URL": db_url,
            "TRUSTGRID_JWT_SECRET": TEST_SECRET,
            "TRUSTGRID_DATA_DIR": str(data_dir),
            "TRUSTGRID_COLLECT_SCHEDULER": "false",
        }
        proc = subprocess.run(
            [sys.executable, "-m", "trustgrid.worker", "--once", "--no-schedule"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

        done = client.get(
            f"{API}/jobs/{job1['id']}", headers={**admin, "X-Organization": org_a}
        ).json()
        assert done["status"] == "done"
        assert done["result"]["accepted"] == 50
        assert done["result"]["duplicates"] == 0
