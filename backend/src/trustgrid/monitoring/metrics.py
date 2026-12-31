"""Zero-dependency Prometheus text-format v0.0.4 registry and ASGI metrics middleware (PLT-12).

Cardinality safety:
  * HTTP metrics label by FastAPI's matched route template (e.g. ``/api/v1/users/{user_id}``),
    never raw request paths. Unmatched 404 probes collapse to ``route="unmatched"``.
"""

import threading
import time
from collections import defaultdict
from datetime import UTC, datetime

from sqlalchemy.orm import Session
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from structlog.contextvars import bind_contextvars, unbind_contextvars

from trustgrid.core.config import Settings
from trustgrid.monitoring.health import evaluate_health_alerts
from trustgrid.monitoring.tracing import (
    RecordedSpan,
    SpanRecorder,
    format_traceparent,
    new_span_id,
    now_unix_ns,
    parse_traceparent,
)

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
DEFAULT_BUCKETS: tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _fmt_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    pairs = ",".join(f'{k}="{_escape_label(v)}"' for k, v in sorted(labels.items()))
    return "{" + pairs + "}"


class MetricsRegistry:
    """Thread-safe HTTP counters, latency histograms, and in-flight gauge."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._in_flight: int = 0
        self._requests: dict[tuple[str, str, str], int] = defaultdict(int)
        self._hist_buckets: dict[tuple[str, str], list[int]] = {}
        self._hist_sum: dict[tuple[str, str], float] = defaultdict(float)
        self._hist_count: dict[tuple[str, str], int] = defaultdict(int)

    def inc_in_flight(self) -> None:
        with self._lock:
            self._in_flight += 1

    def dec_in_flight(self) -> None:
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)

    def observe_request(
        self, method: str, route: str, status_code: int, duration_seconds: float
    ) -> None:
        key_req = (method.upper(), route, str(status_code))
        key_hist = (method.upper(), route)
        with self._lock:
            self._requests[key_req] += 1
            buckets = self._hist_buckets.get(key_hist)
            if buckets is None:
                buckets = [0] * len(DEFAULT_BUCKETS)
                self._hist_buckets[key_hist] = buckets
            for idx, bound in enumerate(DEFAULT_BUCKETS):
                if duration_seconds <= bound:
                    buckets[idx] += 1
            self._hist_sum[key_hist] += duration_seconds
            self._hist_count[key_hist] += 1

    def render_prometheus(self, session: Session, settings: Settings) -> str:
        """Render all process and live database operational metrics in Prometheus text v0.0.4."""
        _overall, alerts, live = evaluate_health_alerts(session, settings, now=datetime.now(UTC))
        lines: list[str] = []

        with self._lock:
            in_flight = self._in_flight
            req_snapshot = sorted(self._requests.items())
            hist_keys = sorted(self._hist_count.keys())
            hist_buckets = {k: list(self._hist_buckets[k]) for k in hist_keys}
            hist_sum = {k: self._hist_sum[k] for k in hist_keys}
            hist_count = {k: self._hist_count[k] for k in hist_keys}

        # 1. HTTP requests counter
        lines.append("# HELP trustgrid_http_requests_total Total HTTP requests handled.")
        lines.append("# TYPE trustgrid_http_requests_total counter")
        for (method, route, status), count in req_snapshot:
            lbl = _fmt_labels({"method": method, "route": route, "status": status})
            lines.append(f"trustgrid_http_requests_total{lbl} {count}")

        # 2. HTTP duration histogram
        lines.append(
            "# HELP trustgrid_http_request_duration_seconds HTTP request latency in seconds."
        )
        lines.append("# TYPE trustgrid_http_request_duration_seconds histogram")
        for method, route in hist_keys:
            bcounts = hist_buckets[(method, route)]
            for idx, bound in enumerate(DEFAULT_BUCKETS):
                lbl = _fmt_labels({"method": method, "route": route, "le": str(bound)})
                lines.append(f"trustgrid_http_request_duration_seconds_bucket{lbl} {bcounts[idx]}")
            inf_lbl = _fmt_labels({"method": method, "route": route, "le": "+Inf"})
            lines.append(
                f"trustgrid_http_request_duration_seconds_bucket{inf_lbl} "
                f"{hist_count[(method, route)]}"
            )
            base_lbl = _fmt_labels({"method": method, "route": route})
            lines.append(
                f"trustgrid_http_request_duration_seconds_sum{base_lbl} "
                f"{hist_sum[(method, route)]:.6f}"
            )
            lines.append(
                f"trustgrid_http_request_duration_seconds_count{base_lbl} "
                f"{hist_count[(method, route)]}"
            )

        # 3. In-flight gauge
        lines.append("# HELP trustgrid_http_requests_in_flight Currently active HTTP requests.")
        lines.append("# TYPE trustgrid_http_requests_in_flight gauge")
        lines.append(f"trustgrid_http_requests_in_flight {in_flight}")

        # 4. Database & operational gauges
        lines.append("# HELP trustgrid_db_up 1 when the database responds to SELECT 1, else 0.")
        lines.append("# TYPE trustgrid_db_up gauge")
        lines.append(f"trustgrid_db_up {1 if live.db_up else 0}")

        lines.append("# HELP trustgrid_jobs_total Background jobs grouped by status and kind.")
        lines.append("# TYPE trustgrid_jobs_total gauge")
        for (status, kind), count in sorted(live.jobs_by_status_kind.items()):
            lbl = _fmt_labels({"status": status, "kind": kind})
            lines.append(f"trustgrid_jobs_total{lbl} {count}")

        lines.append("# HELP trustgrid_collectors_failing Enabled collectors with recent failures.")
        lines.append("# TYPE trustgrid_collectors_failing gauge")
        lines.append(f"trustgrid_collectors_failing {live.collectors_failing}")

        lines.append(
            "# HELP trustgrid_last_backup_age_seconds Seconds since last OK backup (-1 if none)."
        )
        lines.append("# TYPE trustgrid_last_backup_age_seconds gauge")
        age_val = (
            f"{live.last_backup_age_seconds:.1f}"
            if live.last_backup_age_seconds is not None
            else "-1"
        )
        lines.append(f"trustgrid_last_backup_age_seconds {age_val}")

        lines.append(
            "# HELP trustgrid_last_backup_restore_ok 1 if latest tested backup passed restore."
        )
        lines.append("# TYPE trustgrid_last_backup_restore_ok gauge")
        restore_val = (
            1
            if live.last_backup_restore_ok is True
            else (0 if live.last_backup_restore_ok is False else -1)
        )
        lines.append(f"trustgrid_last_backup_restore_ok {restore_val}")

        lines.append("# HELP trustgrid_health_alerts_active Active self-health alerts by severity.")
        lines.append("# TYPE trustgrid_health_alerts_active gauge")
        for sev in ("warning", "critical"):
            cnt = sum(1 for a in alerts if a.severity == sev)
            lines.append(f'trustgrid_health_alerts_active{{severity="{sev}"}} {cnt}')

        return "\n".join(lines) + "\n"


def _header_value(scope: Scope, target: bytes) -> str | None:
    for name, value in scope.get("headers") or ():
        if name.lower() == target:
            return bytes(value).decode("latin-1")
    return None


class MetricsMiddleware:
    """ASGI middleware recording Prometheus HTTP metrics and W3C Trace Context spans."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        registry: MetricsRegistry,
        tracer: SpanRecorder,
    ) -> None:
        self.app = app
        self.registry = registry
        self.tracer = tracer

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET"))
        incoming_tp = _header_value(scope, b"traceparent")
        trace_id, parent_span_id, flags = parse_traceparent(incoming_tp)
        span_id = new_span_id()
        response_tp = format_traceparent(trace_id, span_id, flags)

        bind_contextvars(trace_id=trace_id, span_id=span_id)
        self.registry.inc_in_flight()
        start_mono = time.monotonic()
        start_ns = now_unix_ns()
        status_code = 500

        async def send_with_trace(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = list(message.get("headers") or [])
                headers.append((b"traceparent", response_tp.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, send_with_trace)
        finally:
            duration = max(0.0, time.monotonic() - start_mono)
            end_ns = now_unix_ns()
            self.registry.dec_in_flight()
            route_obj = scope.get("route")
            raw_route = getattr(route_obj, "path", None) if route_obj is not None else None
            if raw_route:
                route_template = str(raw_route)
                raw_path = str(scope.get("path", ""))
                if raw_path.startswith("/api/v1") and not route_template.startswith("/api/v1"):
                    route_template = f"/api/v1{route_template}"
            else:
                route_template = "unmatched"
            self.registry.observe_request(method, route_template, status_code, duration)
            self.tracer.record(
                RecordedSpan(
                    trace_id=trace_id,
                    span_id=span_id,
                    parent_span_id=parent_span_id,
                    name=f"{method} {route_template}",
                    start_time_ns=start_ns,
                    end_time_ns=end_ns,
                    attributes={
                        "http.method": method,
                        "http.route": route_template,
                        "http.status_code": status_code,
                    },
                    status_code=status_code,
                )
            )
            unbind_contextvars("trace_id", "span_id")
