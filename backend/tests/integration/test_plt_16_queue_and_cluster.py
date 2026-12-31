"""PLT-16: Redpanda/Kafka streaming queue, DLQ consumer worker, and hardened K8s manifests."""

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from helpers import GOOD_PASSWORD, add_user, make_app, make_settings
from trustgrid.core.errors import ExternalCallsDisabledError
from trustgrid.schemas.user import Role
from trustgrid.worker.handlers import HandlerRegistry, JobContext
from trustgrid.worker.queue import QueueMessage, RedpandaRestQueue
from trustgrid.worker.queue_consumer import QueueWorker

API = "/api/v1"


class FakeRedpandaProxy:
    """In-memory Redpanda Pandaproxy / Kafka REST Proxy v2 broker for deterministic tests."""

    def __init__(self) -> None:
        self.topics: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.subscriptions: dict[str, list[str]] = {}
        self.cursors: dict[tuple[str, str], int] = defaultdict(int)
        self.committed: dict[tuple[str, str], int] = {}

    def handle(
        self, method: str, url: str, body: bytes, headers: dict[str, str]
    ) -> tuple[int, bytes]:
        _ = headers
        path = url.split("://", 1)[1].split("/", 1)[1]
        path = "/" + path.split("?", 1)[0]
        data = json.loads(body.decode("utf-8")) if body else {}

        if method == "GET" and path == "/topics":
            return 200, json.dumps(sorted(self.topics.keys())).encode("utf-8")

        if method == "POST" and path.startswith("/topics/"):
            topic = path[len("/topics/") :]
            offsets = []
            for rec in data["records"]:
                off = len(self.topics[topic])
                self.topics[topic].append({"topic": topic, "partition": 0, "offset": off, **rec})
                offsets.append({"partition": 0, "offset": off})
            return 200, json.dumps({"offsets": offsets}).encode("utf-8")

        if method == "POST" and path.startswith("/consumers/") and "/instances/" not in path:
            return 200, json.dumps({"instance_id": data["name"]}).encode("utf-8")

        if method == "POST" and path.endswith("/subscription"):
            inst = path.split("/instances/", 1)[1].split("/", 1)[0]
            self.subscriptions[inst] = list(data["topics"])
            return 204, b""

        if method == "GET" and path.endswith("/records"):
            inst = path.split("/instances/", 1)[1].split("/", 1)[0]
            out = []
            for topic in self.subscriptions.get(inst, []):
                start = self.cursors[(inst, topic)]
                batch = self.topics[topic][start:]
                self.cursors[(inst, topic)] = start + len(batch)
                out.extend(batch)
            return 200, json.dumps(out).encode("utf-8")

        if method == "POST" and path.endswith("/offsets"):
            inst = path.split("/instances/", 1)[1].split("/", 1)[0]
            for item in data["offsets"]:
                self.committed[(inst, item["topic"])] = int(item["offset"])
            return 204, b""

        if method == "DELETE" and "/instances/" in path:
            inst = path.split("/instances/", 1)[1]
            self.subscriptions.pop(inst, None)
            return 204, b""

        return 404, b"not found"


def _login(client: TestClient, email: str) -> dict[str, str]:
    r = client.post(f"{API}/auth/login", json={"email": email, "password": GOOD_PASSWORD})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_plt_16_t01_redpanda_queue_tenant_partitioning_poll_and_commit() -> None:
    """PLT-16-T01: RedpandaRestQueue partitions by org_id, refuses wildcard, polls & commits."""
    broker = FakeRedpandaProxy()
    settings = make_settings(
        queue_backend="kafka",
        kafka_rest_url="http://redpanda.internal:8082",
        kafka_topic_prefix="trustgrid",
        allow_external_calls=True,
    )
    q = RedpandaRestQueue(settings, http_call=broker.handle)
    assert q.health() is True

    # Blank or wildcard org_id is refused fail-closed.
    with pytest.raises(ValueError, match="organization_id"):
        q.publish("jobs", QueueMessage(id="m0", organization_id="", kind="detect", payload={}))
    with pytest.raises(ValueError, match="organization_id"):
        q.publish(
            "jobs", QueueMessage(id="m0", organization_id="__all__", kind="detect", payload={})
        )

    # Publish tenant-keyed message.
    res = q.publish(
        "jobs",
        QueueMessage(
            id="m1",
            organization_id="org-a",
            kind="detect",
            payload={"days": 7},
            traceparent="00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        ),
    )
    assert res.topic == "trustgrid.jobs"
    assert res.offset == 0
    assert broker.topics["trustgrid.jobs"][0]["key"] == "org-a"

    # Subscribe, poll, commit offset, close.
    q.create_consumer("worker-1", "jobs")
    recs = q.poll("worker-1")
    assert len(recs) == 1
    assert recs[0].key == "org-a"
    assert recs[0].message.traceparent == "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
    q.commit_offsets("worker-1", recs)
    assert broker.committed[("worker-1", "trustgrid.jobs")] == 0
    q.close_consumer("worker-1")


def test_plt_16_t02_queue_worker_executes_retries_and_dead_letters_poison_messages(
    tmp_path: Path,
) -> None:
    """PLT-16-T02: QueueWorker processes valid jobs, retries transient failures, routes to DLQ."""
    broker = FakeRedpandaProxy()
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'qw.db'}",
        queue_backend="kafka",
        kafka_rest_url="http://redpanda.internal:8082",
        kafka_max_retries=2,
        allow_external_calls=True,
    )
    q = RedpandaRestQueue(app.state.settings, http_call=broker.handle)

    seen_orgs: list[str] = []

    def ok_handler(ctx: JobContext) -> dict[str, Any]:
        seen_orgs.append(ctx.job.organization_id)
        return {"ok": True}

    def poison_handler(_ctx: JobContext) -> dict[str, Any]:
        raise RuntimeError("permanent downstream error")

    reg = HandlerRegistry({"good_job": ok_handler, "poison_job": poison_handler})
    worker = QueueWorker(
        app.state.session_factory, app.state.settings, q, worker_id="w-1", registry=reg
    )

    q.publish("jobs", QueueMessage(id="j-ok", organization_id="org-a", kind="good_job", payload={}))
    q.publish(
        "jobs", QueueMessage(id="j-bad", organization_id="org-b", kind="poison_job", payload={})
    )

    # First poll: j-ok succeeds, j-bad attempt 1 fails and is requeued as attempt 2.
    s1 = worker.poll_and_process_once()
    assert s1.processed == 1
    assert s1.retried == 1
    assert s1.dead_lettered == 0
    assert seen_orgs == ["org-a"]

    # Second poll: j-bad attempt 2 fails and hits kafka_max_retries=2 -> routed to trustgrid.dlq!
    s2 = worker.poll_and_process_once()
    assert s2.processed == 0
    assert s2.retried == 0
    assert s2.dead_lettered == 1
    assert len(broker.topics["trustgrid.dlq"]) == 1
    dlq_val = broker.topics["trustgrid.dlq"][0]["value"]
    assert dlq_val["id"] == "j-bad"
    assert dlq_val["organization_id"] == "org-b"
    assert "permanent downstream error" in dlq_val["payload"]["error"]
    worker.close()


def test_plt_16_t03_https_push_async_publishes_to_kafka_and_queue_status_endpoint(
    tmp_path: Path,
) -> None:
    """PLT-16-T03: TEL-19 async push publishes to Redpanda; /jobs/queue-status reports kafka."""
    broker = FakeRedpandaProxy()
    app = make_app(
        db_url=f"sqlite:///{tmp_path / 'kpush.db'}",
        data_dir=tmp_path / "data",
        queue_backend="kafka",
        kafka_rest_url="http://redpanda.internal:8082",
        allow_external_calls=True,
    )
    app.state.stream_queue = RedpandaRestQueue(app.state.settings, http_call=broker.handle)

    with TestClient(app) as client:
        add_user(app, email="admin@kq.test", role=Role.ADMIN)
        admin = _login(client, "admin@kq.test")
        org = client.post(f"{API}/organizations", json={"name": "KOrg"}, headers=admin).json()["id"]

        st = client.get(f"{API}/jobs/queue-status", headers=admin)
        assert st.status_code == 200
        assert st.json()["backend"] == "kafka"
        assert st.json()["topic_prefix"] == "trustgrid"
        assert st.json()["healthy"] is True

        key = client.post(
            f"{API}/api-keys",
            json={"name": "KPush", "scopes": ["logs:push"], "expires_in_days": 30},
            headers={**admin, "X-Organization": org},
        ).json()["api_key"]
        batch = (
            '{"published":"2026-12-30T12:00:00Z","eventType":"user.session.start",'
            '"actor":{"id":"u1","alternateId":"k@corp.test"},"outcome":{"result":"SUCCESS"}}\n'
        )
        r = client.post(
            f"{API}/ingest/push",
            params={"parser": "okta", "source_id": "okta-k", "mode": "async"},
            content=batch,
            headers={
                "X-API-Key": key,
                "Content-Type": "application/x-ndjson",
                "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            },
        )
        assert r.status_code == 202, r.text
        assert len(broker.topics["trustgrid.jobs"]) == 1
        queued = broker.topics["trustgrid.jobs"][0]
        assert queued["key"] == org
        assert queued["value"]["kind"] == "event_ingest"
        assert queued["value"]["traceparent"].startswith("00-4bf92f3577b34da6a3ce929d0e0e4736-")


def test_plt_16_t04_external_calls_gate_and_hardened_kubernetes_manifests() -> None:
    """PLT-16-T04: Kafka queue obeys allow_external_calls; all K8s manifests pass security audit."""
    blocked = make_settings(
        queue_backend="kafka",
        kafka_rest_url="http://redpanda.internal:8082",
        allow_external_calls=False,
    )
    with pytest.raises(ExternalCallsDisabledError):
        RedpandaRestQueue(blocked).publish(
            "jobs", QueueMessage(id="m1", organization_id="org-a", kind="detect", payload={})
        )

    root = Path(__file__).resolve().parents[3]
    k8s_dir = root / "deploy" / "k8s"
    kust = yaml.safe_load((k8s_dir / "kustomization.yaml").read_text(encoding="utf-8"))
    resources = kust["resources"]
    assert "secret.example.yaml" not in resources  # never apply example secrets directly

    kinds_seen: set[str] = set()
    deployments_with_pdb: set[str] = set()
    deployment_names: set[str] = set()

    for rel in resources:
        path = k8s_dir / rel
        assert path.is_file(), f"Missing K8s manifest referenced by kustomization.yaml: {rel}"
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not doc:
                continue
            kind = doc["kind"]
            kinds_seen.add(kind)
            if kind == "Namespace":
                assert (
                    doc["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"
                )
            elif kind in ("Deployment", "Job"):
                if kind == "Deployment":
                    deployment_names.add(doc["metadata"]["name"])
                    assert doc["spec"]["replicas"] >= 2
                pod_spec = doc["spec"]["template"]["spec"]
                assert pod_spec["automountServiceAccountToken"] is False
                assert pod_spec["securityContext"]["runAsNonRoot"] is True
                assert pod_spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
                for c in pod_spec["containers"]:
                    sc = c["securityContext"]
                    assert sc["allowPrivilegeEscalation"] is False
                    assert sc["readOnlyRootFilesystem"] is True
                    assert sc["capabilities"]["drop"] == ["ALL"]
                    assert c["resources"]["requests"]["cpu"]
                    assert c["resources"]["requests"]["memory"]
                    assert c["resources"]["limits"]["cpu"]
                    assert c["resources"]["limits"]["memory"]
            elif kind == "PodDisruptionBudget":
                deployments_with_pdb.add(doc["metadata"]["name"])
            elif kind == "Ingress":
                assert doc["spec"]["tls"]

    assert {
        "Namespace",
        "Deployment",
        "Job",
        "HorizontalPodAutoscaler",
        "PodDisruptionBudget",
        "Ingress",
        "NetworkPolicy",
    } <= kinds_seen
    assert deployment_names == deployments_with_pdb

    compose = yaml.safe_load((root / "compose.yaml").read_text(encoding="utf-8"))
    assert "redpanda" in compose["services"]
    assert "cluster" in compose["services"]["redpanda"]["profiles"]
