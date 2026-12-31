"""Streaming queue worker consuming tenant-keyed jobs from Redpanda / Kafka (PLT-16)."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.db.job_repository import BackgroundJob
from trustgrid.worker.handlers import HandlerRegistry, JobContext, default_registry
from trustgrid.worker.queue import ConsumedRecord, QueueMessage, RedpandaRestQueue
from trustgrid.worker.runner import make_worker_id

log = get_logger("trustgrid.worker.queue_consumer")


@dataclass(frozen=True)
class QueueBatchStats:
    processed: int
    retried: int
    dead_lettered: int


class QueueWorker:
    """Consumes ``QueueMessage`` records from Redpanda/Kafka and runs ``HandlerRegistry`` jobs."""

    def __init__(
        self,
        session_factory: Callable[[], Session],
        settings: Settings,
        queue: RedpandaRestQueue,
        *,
        worker_id: str | None = None,
        registry: HandlerRegistry | None = None,
        topic_suffix: str = "jobs",
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._queue = queue
        self.worker_id = worker_id or make_worker_id()
        self._registry = registry or default_registry()
        self._topic_suffix = topic_suffix
        self._subscribed = False

    def ensure_subscribed(self) -> None:
        if not self._subscribed:
            self._queue.create_consumer(self.worker_id, self._topic_suffix)
            self._subscribed = True

    def _to_job(self, msg: QueueMessage) -> BackgroundJob:
        now = datetime.now(UTC)
        return BackgroundJob(
            id=msg.id,
            organization_id=msg.organization_id,
            kind=msg.kind,
            status="running",
            idempotency_key=msg.idempotency_key,
            payload=msg.payload,
            result=None,
            error=None,
            worker_id=self.worker_id,
            lease_until=None,
            attempts=msg.attempt,
            max_attempts=self._settings.kafka_max_retries,
            created_at=now,
            started_at=now,
            finished_at=None,
            updated_at=now,
        )

    def poll_and_process_once(self) -> QueueBatchStats:
        """Poll one batch, run each tenant-scoped handler, retry/DLQ on failure, commit offsets."""
        self.ensure_subscribed()
        records = self._queue.poll(self.worker_id)
        if not records:
            return QueueBatchStats(0, 0, 0)

        processed = 0
        retried = 0
        dead_lettered = 0
        handled: list[ConsumedRecord] = []

        for rec in records:
            msg = rec.message
            handler = self._registry.get(msg.kind)
            if handler is None:
                self._queue.publish_dlq(msg, error=f"Unknown job kind: {msg.kind}")
                dead_lettered += 1
                handled.append(rec)
                continue

            ctx = JobContext(
                session_factory=self._session_factory,
                settings=self._settings,
                worker_id=self.worker_id,
                job=self._to_job(msg),
                renew_lease=lambda: True,
            )
            try:
                handler(ctx)
                processed += 1
            except Exception as err:  # noqa: BLE001 - worker must catch failures for retry/DLQ
                err_text = f"{type(err).__name__}: {err}"
                if msg.attempt < self._settings.kafka_max_retries:
                    retry_msg = QueueMessage(
                        id=msg.id,
                        organization_id=msg.organization_id,
                        kind=msg.kind,
                        payload=msg.payload,
                        idempotency_key=msg.idempotency_key,
                        attempt=msg.attempt + 1,
                        enqueued_at=msg.enqueued_at,
                        traceparent=msg.traceparent,
                    )
                    self._queue.publish(self._topic_suffix, retry_msg)
                    retried += 1
                    log.warning(
                        "queue_job_requeued",
                        job_id=msg.id,
                        kind=msg.kind,
                        attempt=retry_msg.attempt,
                    )
                else:
                    self._queue.publish_dlq(msg, error=err_text)
                    dead_lettered += 1
                    log.error(
                        "queue_job_dead_lettered",
                        job_id=msg.id,
                        kind=msg.kind,
                        attempts=msg.attempt,
                    )
            handled.append(rec)

        self._queue.commit_offsets(self.worker_id, handled)
        return QueueBatchStats(processed=processed, retried=retried, dead_lettered=dead_lettered)

    def close(self) -> None:
        if self._subscribed:
            self._queue.close_consumer(self.worker_id)
            self._subscribed = False
