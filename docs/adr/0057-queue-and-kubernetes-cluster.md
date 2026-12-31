# ADR-0057: Redpanda/Kafka Streaming Queue and Kubernetes Cluster Deployment (PLT-16)

- **Status:** Accepted
- **Date:** 2026-12-31
- **Feature:** `PLT-16` (builds on `PLT-09`, `PLT-11`, `PLT-12`, `TEL-19`)

## Context

Single-host and small-cluster deployments run reliably on PostgreSQL-backed `background_jobs` (`PLT-09`) and Docker Compose (`PLT-11`). When measured ingestion volume or HA/SLA requirements exceed a single host, operators need a distributed streaming queue (Redpanda or Kafka) and hardened Kubernetes manifests with autoscaling, disruption budgets, TLS ingress, and network isolation.

## Decision

1. **Redpanda / Kafka REST Proxy adapter (`worker/queue.py`, `worker/queue_consumer.py`):**
   - Selected via `TRUSTGRID_QUEUE_BACKEND=kafka` + `TRUSTGRID_KAFKA_REST_URL` (gated behind `TRUSTGRID_ALLOW_EXTERNAL_CALLS=true`). Uses the standard Pandaproxy / Kafka REST Proxy v2 HTTP protocol so no native `librdkafka` binary dependency is required.
   - Every message is partitioned by `organization_id` (refusing blank or wildcard `__all__`), carries optional W3C `traceparent` (`PLT-12`), retries up to `TRUSTGRID_KAFKA_MAX_RETRIES`, and routes exhausted poison messages to `{prefix}.dlq` before committing offsets.
   - `POST /api/v1/ingest/push?mode=async` (`TEL-19`) publishes directly to `{prefix}.jobs` when `queue_backend=kafka`; `GET /api/v1/jobs/queue-status` exposes live backend health.
2. **Hardened Kubernetes deployment (`deploy/k8s/`):**
   - Kustomize-ready manifests enforcing Kubernetes Pod Security Standards `restricted` namespace, non-root UIDs, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, explicit CPU/memory requests & limits, HA replicas (`>=2`), `HorizontalPodAutoscaler`, `PodDisruptionBudget`, pre-rollout Alembic migration `Job`, TLS-only `Ingress`, and default-deny `NetworkPolicy`.
   - `compose.yaml` adds `redpanda` under `profiles: ["scale", "cluster"]` for local cluster testing.

## Consequences

- Operators only enable Kafka/Redpanda and Kubernetes when scale or availability demands it; default `queue_backend="db"` keeps single-node deployments simple and self-contained.
- Real production secrets are kept out of manifests (`secret.example.yaml` is excluded from `kustomization.yaml` so teams inject secrets via External Secrets / Vault).
