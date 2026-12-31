"""PLT-09-T03: Ingest 100,000 events in a worker while calling the API -> p95 < 500 ms."""

import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from helpers import GOOD_PASSWORD, TEST_SECRET, add_user, make_app
from pg_helpers import temporary_pg_database
from trustgrid.db.migrate import upgrade
from trustgrid.db.models import EventRecord
from trustgrid.db.tenancy import scope_session
from trustgrid.schemas.organization import DEFAULT_ORGANIZATION_ID
from trustgrid.schemas.user import Role

API = "/api/v1"
EVENT_COUNT = 100_000


def _generate_100k_okta_ndjson() -> bytes:
    base = datetime(2026, 11, 1, 0, 0, 0, tzinfo=UTC)
    lines = []
    for i in range(EVENT_COUNT):
        ts = (base + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.append(
            json.dumps(
                {
                    "uuid": f"perf-100k-{i}",
                    "published": ts,
                    "eventType": "user.session.start",
                    "actor": {"id": f"u-{i % 200}", "alternateId": f"user{i % 200}@perf.test"},
                    "outcome": {"result": "SUCCESS"},
                    "client": {
                        "ipAddress": f"10.{(i // 65025) % 255}.{(i // 255) % 255}.{i % 255}"
                    },
                }
            )
        )
    return ("\n".join(lines) + "\n").encode()


@pytest.mark.performance
def test_plt_09_t03_ingest_100k_events_keeps_api_p95_under_500ms(tmp_path: Path) -> None:
    """PLT-09-T03: Ingest 100,000 events while calling the API -> API p95 latency < 500 ms."""
    with temporary_pg_database("plt09_t03_100k") as (_name, db_url):
        upgrade(db_url)
        data_dir = tmp_path / "data"
        app = make_app(
            db_url=db_url,
            data_dir=data_dir,
            worker_mode="external",
            collect_scheduler=False,
        )
        payload = _generate_100k_okta_ndjson()

        with TestClient(app) as client:
            add_user(app, email="admin@perf.test", role=Role.ADMIN)
            token = client.post(
                f"{API}/auth/login",
                json={"email": "admin@perf.test", "password": GOOD_PASSWORD},
            ).json()["access_token"]
            headers = {
                "Authorization": f"Bearer {token}",
                "X-Organization": DEFAULT_ORGANIZATION_ID,
            }

            # Enqueue the 100,000-event log file via the async jobs endpoint (returns immediately).
            t_enqueue = time.perf_counter()
            queued = client.post(
                f"{API}/jobs/events-ingest",
                params={"parser": "okta", "source_id": "okta-perf"},
                content=payload,
                headers={**headers, "Content-Type": "application/x-ndjson"},
            )
            enqueue_ms = (time.perf_counter() - t_enqueue) * 1000
            assert queued.status_code == 202, queued.text
            job_id = queued.json()["id"]

            # Launch an external worker OS process to ingest all 100,000 events.
            env = {
                **os.environ,
                "TRUSTGRID_ENV": "test",
                "TRUSTGRID_DB_URL": db_url,
                "TRUSTGRID_JWT_SECRET": TEST_SECRET,
                "TRUSTGRID_DATA_DIR": str(data_dir),
                "TRUSTGRID_COLLECT_SCHEDULER": "false",
            }
            worker_proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "trustgrid.worker",
                    "--poll-seconds",
                    "0.05",
                    "--no-schedule",
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            latencies_ms: list[float] = []
            endpoints = [
                f"{API}/health",
                f"{API}/identities",
                f"{API}/events/parsers",
                f"{API}/jobs",
                f"{API}/jobs/{job_id}",
            ]
            try:
                deadline = time.monotonic() + 180.0
                idx = 0
                status = "queued"
                while time.monotonic() < deadline:
                    url = endpoints[idx % len(endpoints)]
                    idx += 1
                    req_headers = {} if url.endswith("/health") else headers
                    t0 = time.perf_counter()
                    resp = client.get(url, headers=req_headers)
                    elapsed_ms = (time.perf_counter() - t0) * 1000
                    assert resp.status_code == 200, (url, resp.status_code, resp.text)
                    latencies_ms.append(elapsed_ms)

                    if url.endswith(f"/jobs/{job_id}"):
                        status = resp.json()["status"]
                        if status in ("done", "failed"):
                            break
                    time.sleep(0.01)

                assert status == "done", f"Worker did not finish cleanly (status={status})"
            finally:
                worker_proc.terminate()
                try:
                    worker_proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    worker_proc.kill()

            job_final = client.get(f"{API}/jobs/{job_id}", headers=headers).json()
            assert job_final["result"]["accepted"] == EVENT_COUNT
            assert job_final["result"]["duplicates"] == 0

            with app.state.session_factory() as session:
                scope_session(session, DEFAULT_ORGANIZATION_ID)
                stored = session.scalar(select(func.count()).select_from(EventRecord)) or 0
                assert stored == EVENT_COUNT

            latencies_ms.sort()
            p95_index = max(0, int(0.95 * len(latencies_ms)) - 1)
            p95_ms = latencies_ms[p95_index]
            assert len(latencies_ms) >= 50, f"Too few API samples ({len(latencies_ms)})"
            assert p95_ms < 500.0, (
                f"API p95 latency during 100k ingest was {p95_ms:.1f} ms "
                f"(enqueue={enqueue_ms:.1f} ms, samples={len(latencies_ms)})"
            )
