# ADR-0052: Monitoring, Tracing, and Self-Health Alerting (PLT-12)

- **Status:** Accepted
- **Date:** 2026-12-30
- **Feature:** `PLT-12`

## Context

Production enterprise deployments require standardized observability out of the box: Prometheus metrics for request latency/error budgets and worker/backup health, distributed trace correlation across reverse proxies and services, and built-in self-health alerts when background jobs, backups, or collectors degrade.

## Decision

1. **Prometheus exposition (`monitoring/metrics.py`, `GET /api/v1/metrics`):**
   - Zero-dependency, thread-safe Prometheus text-format v0.0.4 registry emitting:
     - `trustgrid_http_requests_total{method,route,status}` (counter)
     - `trustgrid_http_request_duration_seconds` (histogram with standard buckets)
     - `trustgrid_http_requests_in_flight` (gauge)
     - Live DB-scraped gauges: `trustgrid_db_up`, `trustgrid_jobs_total{status,kind}`, `trustgrid_collectors_failing`, `trustgrid_last_backup_age_seconds`, `trustgrid_last_backup_restore_ok`, `trustgrid_health_alerts_active{severity}`.
   - **Cardinality safety:** Labels use FastAPI's matched route template (e.g. `/api/v1/users/{user_id}`) and collapse unmatched 404 probes to `route="unmatched"`.
   - **Protected scraping:** Requires either an administrator JWT (`SETTINGS_MANAGE`) or a dedicated constant-time `TRUSTGRID_METRICS_TOKEN` bearer token.
2. **W3C Trace Context & OpenTelemetry (`monitoring/tracing.py`):**
   - `MetricsMiddleware` propagates incoming W3C `traceparent` headers (or generates fresh trace/span IDs), echoes `traceparent` on responses, binds `trace_id`/`span_id` into `structlog` JSON logs, and buffers spans for optional OTLP/HTTP JSON export (`TRUSTGRID_OTEL_EXPORTER_URL`, gated by `TRUSTGRID_ALLOW_EXTERNAL_CALLS=true`).
3. **Self-health alerts (`monitoring/health.py`, `GET /api/v1/monitoring/alerts` & `deploy/prometheus-alerts.yaml`):**
   - Built-in checks detect DB unreachability, failed or stalled background jobs, missing/overdue backups, failed automated backup restore tests, and repeatedly failing collectors.
   - Ships a ready-to-load `deploy/prometheus-alerts.yaml` rule bundle matching all emitted metric names.

## Consequences

- Operators can point Prometheus directly at `/api/v1/metrics` using `TRUSTGRID_METRICS_TOKEN` without issuing long-lived admin credentials or exposing internal metrics publicly.
- Every structured log line carries `trace_id` and `span_id` for direct correlation with APM traces.
