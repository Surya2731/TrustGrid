"""Raw log archival service: gzip + FND-21 envelope encryption + retention purge (PLT-15)."""

import gzip
import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.crypto.envelope import decrypt_bytes, encrypt_bytes
from trustgrid.crypto.manager import KeyManager
from trustgrid.db.models import RawLogObjectRecord
from trustgrid.db.tenancy import scope_session
from trustgrid.storage.object_store import (
    HttpCall,
    ObjectStorageError,
    ObjectStore,
    object_store_from_settings,
)

log = get_logger("trustgrid.storage.raw_logs")


@dataclass(frozen=True)
class RawLogMeta:
    id: str
    organization_id: str
    source_id: str
    parser: str
    object_key: str
    backend: str
    bucket: str | None
    encrypted: bool
    key_version: int | None
    raw_bytes: int
    stored_bytes: int
    sha256: str
    created_by: str | None
    created_at: datetime


def _meta(row: RawLogObjectRecord) -> RawLogMeta:
    return RawLogMeta(
        id=row.id,
        organization_id=row.organization_id,
        source_id=row.source_id,
        parser=row.parser,
        object_key=row.object_key,
        backend=row.backend,
        bucket=row.bucket,
        encrypted=bool(row.encrypted),
        key_version=row.key_version,
        raw_bytes=int(row.raw_bytes),
        stored_bytes=int(row.stored_bytes),
        sha256=row.sha256,
        created_by=row.created_by,
        created_at=row.created_at,
    )


def _aad_for(organization_id: str, object_key: str) -> bytes:
    return f"trustgrid-rawlog-v1:{organization_id}:{object_key}".encode()


class RawLogArchiveService:
    """Stores, retrieves, verifies, and expires raw log batches per organization."""

    def __init__(
        self,
        settings: Settings,
        *,
        store: ObjectStore | None = None,
        http_call: HttpCall | None = None,
    ) -> None:
        self._settings = settings
        self._store = store
        self._http_call = http_call

    @property
    def store(self) -> ObjectStore:
        if self._store is None:
            self._store = object_store_from_settings(self._settings, http_call=self._http_call)
        return self._store

    def put_batch(
        self,
        session: Session,
        *,
        organization_id: str,
        source_id: str,
        parser: str,
        data: bytes,
        created_by: str | None = None,
        now: datetime | None = None,
    ) -> RawLogMeta:
        moment = now or datetime.now(UTC)
        obj_id = str(uuid4())
        raw_sha = hashlib.sha256(data).hexdigest()
        gz_bytes = gzip.compress(data, compresslevel=6)

        prefix = self._settings.s3_prefix.strip("/")
        ext = ".log.gz.enc" if self._settings.raw_log_encrypt else ".log.gz"
        rel = f"{organization_id}/{source_id}/{moment.strftime('%Y/%m/%d')}/{obj_id}{ext}"
        object_key = f"{prefix}/{rel}" if prefix else rel

        key_version: int | None = None
        if self._settings.raw_log_encrypt:
            mgr = KeyManager(self._settings)
            mgr.ensure_active_key(session, "backups", created_by=created_by)
            active_ver, keys = mgr.unwrap_all(session, "backups")
            key_version = active_ver
            stored_payload = encrypt_bytes(
                gz_bytes,
                keys[active_ver],
                active_ver,
                aad=_aad_for(organization_id, object_key),
            )
        else:
            stored_payload = gz_bytes

        self.store.put(object_key, stored_payload)
        scope_session(session, organization_id)
        row = RawLogObjectRecord(
            id=obj_id,
            organization_id=organization_id,
            source_id=source_id,
            parser=parser,
            object_key=object_key,
            backend=self.store.backend_name,
            bucket=self.store.bucket_name,
            encrypted=self._settings.raw_log_encrypt,
            key_version=key_version,
            raw_bytes=len(data),
            stored_bytes=len(stored_payload),
            sha256=raw_sha,
            created_by=created_by,
            created_at=moment,
        )
        session.add(row)
        session.flush()
        log.info(
            "raw_log_archived",
            organization_id=organization_id,
            source_id=source_id,
            backend=self.store.backend_name,
            encrypted=row.encrypted,
            raw_bytes=len(data),
            stored_bytes=len(stored_payload),
        )
        return _meta(row)

    def list_batches(
        self, session: Session, *, source_id: str | None = None, limit: int = 100
    ) -> list[RawLogMeta]:
        stmt = (
            select(RawLogObjectRecord).order_by(RawLogObjectRecord.created_at.desc()).limit(limit)
        )
        if source_id:
            stmt = stmt.where(RawLogObjectRecord.source_id == source_id)
        return [_meta(r) for r in session.scalars(stmt).all()]

    def get_batch(self, session: Session, object_id: str) -> tuple[RawLogMeta, bytes]:
        row = session.scalar(select(RawLogObjectRecord).where(RawLogObjectRecord.id == object_id))
        if row is None:
            raise NotFoundError("Raw log object not found")
        blob = self.store.get(row.object_key)
        if row.encrypted:
            _ver, keys = KeyManager(self._settings).unwrap_all(session, "backups")
            try:
                gz_bytes = decrypt_bytes(
                    blob, keys, aad=_aad_for(row.organization_id, row.object_key)
                )
            except ValueError as err:
                raise ObjectStorageError(f"Raw log decryption failed: {err}") from None
        else:
            gz_bytes = blob
        raw = gzip.decompress(gz_bytes)
        if hashlib.sha256(raw).hexdigest() != row.sha256:
            raise ObjectStorageError("Raw log object failed SHA-256 integrity verification")
        return _meta(row), raw

    def delete_batch(self, session: Session, object_id: str) -> RawLogMeta:
        row = session.scalar(select(RawLogObjectRecord).where(RawLogObjectRecord.id == object_id))
        if row is None:
            raise NotFoundError("Raw log object not found")
        meta = _meta(row)
        self.store.delete(row.object_key)
        session.delete(row)
        session.flush()
        return meta

    def purge_expired(self, session: Session, organization_id: str, *, cutoff: datetime) -> int:
        """Delete raw log objects older than ``cutoff`` from both object storage and DB."""
        scope_session(session, organization_id)
        rows = list(
            session.scalars(
                select(RawLogObjectRecord).where(
                    RawLogObjectRecord.organization_id == organization_id,
                    RawLogObjectRecord.created_at < cutoff,
                )
            ).all()
        )
        for row in rows:
            self.store.delete(row.object_key)
            session.delete(row)
        if rows:
            session.flush()
        return len(rows)
