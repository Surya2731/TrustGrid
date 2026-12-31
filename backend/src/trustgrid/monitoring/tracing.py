"""W3C Trace Context propagation and optional OTLP/HTTP JSON span export (PLT-12)."""

import json
import re
import secrets
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.core.network import require_external_calls

log = get_logger("trustgrid.monitoring.tracing")

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_ZERO_TRACE = "0" * 32
_ZERO_SPAN = "0" * 16

OtlpPost = Callable[[str, bytes, dict[str, str]], int]


def new_trace_id() -> str:
    return secrets.token_hex(16)


def new_span_id() -> str:
    return secrets.token_hex(8)


def parse_traceparent(header: str | None) -> tuple[str, str | None, str]:
    """Parse a W3C ``traceparent`` header, returning ``(trace_id, parent_span_id, flags)``.

    Generates a fresh trace ID if the header is missing or malformed.
    """
    if header:
        match = _TRACEPARENT_RE.fullmatch(header.strip().lower())
        if match and match.group(1) != _ZERO_TRACE and match.group(2) != _ZERO_SPAN:
            return match.group(1), match.group(2), match.group(3)
    return new_trace_id(), None, "01"


def format_traceparent(trace_id: str, span_id: str, flags: str = "01") -> str:
    return f"00-{trace_id}-{span_id}-{flags}"


@dataclass(frozen=True)
class RecordedSpan:
    trace_id: str
    span_id: str
    parent_span_id: str | None
    name: str
    start_time_ns: int
    end_time_ns: int
    attributes: dict[str, str | int]
    status_code: int


class SpanRecorder:
    """Thread-safe bounded in-memory span buffer with optional OTLP/HTTP JSON export."""

    def __init__(
        self,
        settings: Settings,
        *,
        max_spans: int = 500,
        otlp_post: OtlpPost | None = None,
    ) -> None:
        self._settings = settings
        self._lock = threading.Lock()
        self._spans: deque[RecordedSpan] = deque(maxlen=max_spans)
        self._otlp_post = otlp_post

    def record(self, span: RecordedSpan) -> None:
        with self._lock:
            self._spans.append(span)

    def recent(self, limit: int = 50) -> list[RecordedSpan]:
        with self._lock:
            items = list(self._spans)
        return items[-limit:]

    def build_otlp_payload(self, spans: list[RecordedSpan]) -> dict[str, object]:
        """Serialize spans into the OpenTelemetry OTLP/JSON ``ExportTraceServiceRequest`` format."""
        otlp_spans = []
        for sp in spans:
            attrs = [
                {
                    "key": k,
                    "value": {"intValue": str(v)} if isinstance(v, int) else {"stringValue": v},
                }
                for k, v in sp.attributes.items()
            ]
            entry: dict[str, object] = {
                "traceId": sp.trace_id,
                "spanId": sp.span_id,
                "name": sp.name,
                "kind": 2,  # SPAN_KIND_SERVER
                "startTimeUnixNano": str(sp.start_time_ns),
                "endTimeUnixNano": str(sp.end_time_ns),
                "attributes": attrs,
                "status": {"code": 2 if sp.status_code >= 500 else 1},
            }
            if sp.parent_span_id:
                entry["parentSpanId"] = sp.parent_span_id
            otlp_spans.append(entry)
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {
                                "key": "service.name",
                                "value": {"stringValue": self._settings.otel_service_name},
                            }
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "trustgrid.monitoring"},
                            "spans": otlp_spans,
                        }
                    ],
                }
            ]
        }

    def export_otlp(self) -> int:
        """Flush buffered spans to ``settings.otel_exporter_url`` if configured & allowed."""
        url = self._settings.otel_exporter_url
        if not url:
            return 0
        require_external_calls(self._settings, "otlp_trace_export")
        with self._lock:
            if not self._spans:
                return 0
            batch = list(self._spans)
            self._spans.clear()
        payload = json.dumps(self.build_otlp_payload(batch), separators=(",", ":")).encode("utf-8")
        endpoint = url.rstrip("/") + "/v1/traces"
        headers = {"Content-Type": "application/json"}
        poster = self._otlp_post or _default_otlp_post
        status = poster(endpoint, payload, headers)
        if not (200 <= status < 300):
            log.warning("otlp_export_failed", status_code=status, spans=len(batch))
            return 0
        return len(batch)


def _default_otlp_post(url: str, body: bytes, headers: dict[str, str]) -> int:
    resp = httpx.post(url, content=body, headers=headers, timeout=5.0)
    return resp.status_code


def now_unix_ns() -> int:
    return time.time_ns()
