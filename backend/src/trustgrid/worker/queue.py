"""Redpanda / Kafka REST Proxy (Pandaproxy) streaming queue adapter (PLT-16).

Designed for zero native-library dependency while supporting full Kafka/Redpanda semantics:
  * Tenant-keyed partitioning (``key = organization_id``) preserves per-organization ordering.
  * Fail-closed tenant validation refuses blank or wildcard ``__all__`` organization IDs.
  * W3C ``traceparent`` propagation carries distributed traces across async queue hops (PLT-12).
  * Dead-letter topic (``{prefix}.dlq``) preserves messages that exhaust ``kafka_max_retries``.
  * Strictly gated behind ``TRUSTGRID_ALLOW_EXTERNAL_CALLS=true``.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx

from trustgrid.core.config import Settings
from trustgrid.core.errors import ConfigError
from trustgrid.core.logging import get_logger
from trustgrid.core.network import require_external_calls
from trustgrid.db.rls import ALL_ORGANIZATIONS

log = get_logger("trustgrid.worker.queue")

_TOPIC_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
_KAFKA_JSON_V2 = "application/vnd.kafka.json.v2+json"
_KAFKA_V2 = "application/vnd.kafka.v2+json"

QueueHttpCall = Callable[[str, str, bytes, dict[str, str]], tuple[int, bytes]]


class QueueError(RuntimeError):
    """Raised when publishing or consuming from the streaming queue fails."""


@dataclass(frozen=True)
class QueueMessage:
    id: str
    organization_id: str
    kind: str
    payload: dict[str, Any]
    idempotency_key: str | None = None
    attempt: int = 1
    enqueued_at: str = ""
    traceparent: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "organization_id": self.organization_id,
            "kind": self.kind,
            "payload": self.payload,
            "idempotency_key": self.idempotency_key,
            "attempt": self.attempt,
            "enqueued_at": self.enqueued_at or datetime.now(UTC).isoformat(),
            "traceparent": self.traceparent,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "QueueMessage":
        org = str(data.get("organization_id") or "").strip()
        if not org or org == ALL_ORGANIZATIONS:
            raise QueueError("Queue message is missing a valid single organization_id")
        return cls(
            id=str(data.get("id") or uuid4()),
            organization_id=org,
            kind=str(data["kind"]),
            payload=dict(data.get("payload") or {}),
            idempotency_key=data.get("idempotency_key"),
            attempt=max(1, int(data.get("attempt", 1))),
            enqueued_at=str(data.get("enqueued_at") or ""),
            traceparent=data.get("traceparent"),
        )


@dataclass(frozen=True)
class PublishResult:
    topic: str
    partition: int
    offset: int
    message_id: str


@dataclass(frozen=True)
class ConsumedRecord:
    topic: str
    partition: int
    offset: int
    key: str
    message: QueueMessage


def _validate_topic(name: str) -> str:
    if not _TOPIC_RE.fullmatch(name):
        raise ConfigError(f"Invalid Kafka/Redpanda topic name: {name!r}")
    return name


def _require_tenant_org(organization_id: str) -> str:
    cleaned = (organization_id or "").strip()
    if not cleaned or cleaned == ALL_ORGANIZATIONS:
        raise ValueError("Queue messages must specify a single organization_id")
    return cleaned


def _default_http(method: str, url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
    resp = httpx.request(method, url, content=body, headers=headers, timeout=15.0)
    return resp.status_code, resp.content


class RedpandaRestQueue:
    """HTTP client for Redpanda Pandaproxy / Confluent Kafka REST Proxy v2."""

    def __init__(
        self,
        settings: Settings,
        *,
        http_call: QueueHttpCall | None = None,
    ) -> None:
        if not settings.kafka_rest_url:
            raise ConfigError("TRUSTGRID_KAFKA_REST_URL is required when queue_backend=kafka")
        self._settings = settings
        self._base = settings.kafka_rest_url.rstrip("/")
        self._prefix = _validate_topic(settings.kafka_topic_prefix)
        self._group = _validate_topic(settings.kafka_consumer_group)
        self._token = (
            settings.kafka_auth_token.get_secret_value()
            if settings.kafka_auth_token is not None
            else None
        )
        self._http = http_call or _default_http

    @property
    def topic_prefix(self) -> str:
        return self._prefix

    @property
    def consumer_group(self) -> str:
        return self._group

    def topic_name(self, suffix: str) -> str:
        return _validate_topic(f"{self._prefix}.{suffix}")

    def _headers(self, *, content_type: str = _KAFKA_V2, accept: str = _KAFKA_V2) -> dict[str, str]:
        hdrs = {"Content-Type": content_type, "Accept": accept}
        if self._token:
            hdrs["Authorization"] = f"Bearer {self._token}"
        return hdrs

    def _call(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        content_type: str = _KAFKA_V2,
        accept: str = _KAFKA_V2,
    ) -> tuple[int, bytes]:
        require_external_calls(self._settings, "kafka_queue")
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload else b""
        return self._http(
            method,
            f"{self._base}{path}",
            body,
            self._headers(content_type=content_type, accept=accept),
        )

    def health(self) -> bool:
        try:
            status, _ = self._call("GET", "/topics")
            return 200 <= status < 300
        except Exception:  # noqa: BLE001 - health check returns False on unreachable broker
            return False

    def publish(self, topic_suffix: str, message: QueueMessage) -> PublishResult:
        """Publish one tenant-keyed message to ``{prefix}.{topic_suffix}``."""
        org = _require_tenant_org(message.organization_id)
        topic = self.topic_name(topic_suffix)
        status, body = self._call(
            "POST",
            f"/topics/{topic}",
            {"records": [{"key": org, "value": message.to_dict()}]},
            content_type=_KAFKA_JSON_V2,
        )
        if not (200 <= status < 300):
            raise QueueError(f"Queue publish failed (HTTP {status}): {body[:200]!r}")
        parsed = json.loads(body.decode("utf-8"))
        offsets = parsed.get("offsets") or [{}]
        first = offsets[0]
        if first.get("error_code"):
            raise QueueError(f"Broker rejected message: {first.get('error')}")
        return PublishResult(
            topic=topic,
            partition=int(first.get("partition", 0)),
            offset=int(first.get("offset", 0)),
            message_id=message.id,
        )

    def publish_dlq(self, message: QueueMessage, *, error: str) -> PublishResult:
        """Route a poison message that exhausted retries to ``{prefix}.dlq``."""
        dlq_msg = QueueMessage(
            id=message.id,
            organization_id=message.organization_id,
            kind=message.kind,
            payload={
                "original_payload": message.payload,
                "error": error[:500],
                "attempts": message.attempt,
            },
            idempotency_key=message.idempotency_key,
            attempt=message.attempt,
            enqueued_at=message.enqueued_at or datetime.now(UTC).isoformat(),
            traceparent=message.traceparent,
        )
        return self.publish("dlq", dlq_msg)

    def create_consumer(self, instance_id: str, topic_suffix: str = "jobs") -> None:
        safe_inst = _validate_topic(instance_id)
        topic = self.topic_name(topic_suffix)
        status, body = self._call(
            "POST",
            f"/consumers/{self._group}",
            {
                "name": safe_inst,
                "format": "json",
                "auto.offset.reset": "earliest",
                "enable.auto.commit": "false",
            },
        )
        if status not in (200, 409):
            raise QueueError(f"Consumer creation failed (HTTP {status}): {body[:200]!r}")
        sub_status, sub_body = self._call(
            "POST",
            f"/consumers/{self._group}/instances/{safe_inst}/subscription",
            {"topics": [topic]},
        )
        if not (200 <= sub_status < 300):
            raise QueueError(f"Consumer subscribe failed (HTTP {sub_status}): {sub_body[:200]!r}")

    def poll(self, instance_id: str, *, max_bytes: int = 1_048_576) -> list[ConsumedRecord]:
        safe_inst = _validate_topic(instance_id)
        status, body = self._call(
            "GET",
            f"/consumers/{self._group}/instances/{safe_inst}/records?max_bytes={max_bytes}",
            accept=_KAFKA_JSON_V2,
        )
        if not (200 <= status < 300):
            raise QueueError(f"Consumer poll failed (HTTP {status}): {body[:200]!r}")
        raw_items = json.loads(body.decode("utf-8")) if body.strip() else []
        records: list[ConsumedRecord] = []
        for item in raw_items:
            msg = QueueMessage.from_dict(dict(item["value"]))
            records.append(
                ConsumedRecord(
                    topic=str(item["topic"]),
                    partition=int(item["partition"]),
                    offset=int(item["offset"]),
                    key=str(item.get("key") or msg.organization_id),
                    message=msg,
                )
            )
        return records

    def commit_offsets(self, instance_id: str, records: list[ConsumedRecord]) -> None:
        if not records:
            return
        safe_inst = _validate_topic(instance_id)
        latest: dict[tuple[str, int], int] = {}
        for rec in records:
            k = (rec.topic, rec.partition)
            latest[k] = max(latest.get(k, -1), rec.offset)
        offsets = [
            {"topic": topic, "partition": part, "offset": off}
            for (topic, part), off in sorted(latest.items())
        ]
        status, body = self._call(
            "POST",
            f"/consumers/{self._group}/instances/{safe_inst}/offsets",
            {"offsets": offsets},
        )
        if not (200 <= status < 300):
            raise QueueError(f"Offset commit failed (HTTP {status}): {body[:200]!r}")

    def close_consumer(self, instance_id: str) -> None:
        safe_inst = _validate_topic(instance_id)
        self._call("DELETE", f"/consumers/{self._group}/instances/{safe_inst}")
