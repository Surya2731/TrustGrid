"""Key lifecycle management: DEK provisioning, live rotation, re-encryption, KEK rewrap (FND-21)."""

import base64
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from trustgrid.audit.recorder import record
from trustgrid.auth.secret_box import box_from_settings
from trustgrid.core.config import Settings
from trustgrid.core.errors import ConflictError, NotFoundError
from trustgrid.crypto.envelope import KeyringBox, envelope_version
from trustgrid.crypto.providers import KeyProvider, KmsError, provider_from_settings
from trustgrid.db.models import (
    CollectorRecord,
    EncryptionKeyRecord,
    LiveConnectionRecord,
    UserMfaRecord,
)
from trustgrid.db.tenancy import scope_session

KeyPurpose = Literal["secrets", "backups"]
_DEK_BYTES = 32


@dataclass(frozen=True)
class KeyMetadata:
    id: str
    version: int
    purpose: KeyPurpose
    status: Literal["active", "decrypt_only", "retired"]
    provider: str
    kek_ref: str
    created_at: datetime
    rotated_at: datetime | None
    created_by: str | None


@dataclass(frozen=True)
class RotationResult:
    purpose: KeyPurpose
    previous_version: int | None
    new_version: int
    provider: str
    kek_ref: str
    mfa_reencrypted: int
    collectors_reencrypted: int
    live_connections_reencrypted: int


def _meta(row: EncryptionKeyRecord) -> KeyMetadata:
    return KeyMetadata(
        id=row.id,
        version=row.version,
        purpose=row.purpose,  # type: ignore[arg-type]
        status=row.status,  # type: ignore[arg-type]
        provider=row.provider,
        kek_ref=row.kek_ref,
        created_at=row.created_at,
        rotated_at=row.rotated_at,
        created_by=row.created_by,
    )


class KeyManager:
    """Manages wrapped Data Encryption Keys stored in ``encryption_keys``."""

    def __init__(
        self,
        settings: Settings,
        *,
        provider: KeyProvider | None = None,
    ) -> None:
        self._settings = settings
        self._provider = provider or provider_from_settings(settings)

    @property
    def provider(self) -> KeyProvider:
        return self._provider

    def list_keys(
        self, session: Session, *, purpose: KeyPurpose | None = None
    ) -> list[KeyMetadata]:
        query = select(EncryptionKeyRecord).order_by(
            EncryptionKeyRecord.purpose.asc(), EncryptionKeyRecord.version.desc()
        )
        if purpose is not None:
            query = query.where(EncryptionKeyRecord.purpose == purpose)
        return [_meta(row) for row in session.scalars(query).all()]

    def ensure_active_key(
        self,
        session: Session,
        purpose: KeyPurpose = "secrets",
        *,
        created_by: str | None = "system",
        now: datetime | None = None,
    ) -> KeyMetadata:
        existing = session.scalar(
            select(EncryptionKeyRecord).where(
                EncryptionKeyRecord.purpose == purpose,
                EncryptionKeyRecord.status == "active",
            )
        )
        if existing is not None:
            return _meta(existing)
        moment = now or datetime.now(UTC)
        dek = os.urandom(_DEK_BYTES)
        wrapped, kek_ref = self._provider.wrap_key(dek)
        max_ver = (
            session.scalar(
                select(func.max(EncryptionKeyRecord.version)).where(
                    EncryptionKeyRecord.purpose == purpose
                )
            )
            or 0
        )
        row = EncryptionKeyRecord(
            id=str(uuid4()),
            version=max_ver + 1,
            purpose=purpose,
            status="active",
            provider=self._provider.provider_name,
            kek_ref=kek_ref,
            wrapped_key=base64.b64encode(wrapped).decode("ascii"),
            created_at=moment,
            rotated_at=None,
            created_by=created_by,
        )
        session.add(row)
        session.flush()
        return _meta(row)

    def unwrap_all(
        self,
        session: Session,
        purpose: KeyPurpose = "secrets",
        *,
        fallback_providers: dict[str, KeyProvider] | None = None,
    ) -> tuple[int, dict[int, bytes]]:
        """Unwrap every active and decrypt_only DEK for ``purpose``.

        Ensures an active DEK exists first. Returns ``(active_version, {version: dek_bytes})``.
        """
        active = self.ensure_active_key(session, purpose)
        rows = session.scalars(
            select(EncryptionKeyRecord).where(
                EncryptionKeyRecord.purpose == purpose,
                EncryptionKeyRecord.status.in_(("active", "decrypt_only")),
            )
        ).all()
        keys: dict[int, bytes] = {}
        for row in rows:
            prov = (
                self._provider
                if row.provider == self._provider.provider_name
                else (fallback_providers or {}).get(row.provider)
            )
            if prov is None:
                raise KmsError(
                    f"No provider available to unwrap key v{row.version} ({row.provider})"
                )
            wrapped = base64.b64decode(row.wrapped_key.encode("ascii"))
            keys[row.version] = prov.unwrap_key(wrapped, row.kek_ref)
        return active.version, keys

    def secret_box(self, session: Session) -> KeyringBox:
        """Build a versioned KeyringBox for ``secrets`` with legacy Fernet fallback."""
        active_version, keys = self.unwrap_all(session, "secrets")
        return KeyringBox(
            active_version=active_version,
            keys_by_version=keys,
            legacy_box=box_from_settings(self._settings),
        )

    def rotate_key(
        self,
        session: Session,
        purpose: KeyPurpose = "secrets",
        *,
        reencrypt: bool = True,
        actor_email: str | None = "system",
        now: datetime | None = None,
    ) -> RotationResult:
        """Generate a new active DEK, demote the previous one, and optionally re-encrypt all
        stored secrets to the new DEK version in the same transaction."""
        moment = now or datetime.now(UTC)
        current = session.scalar(
            select(EncryptionKeyRecord).where(
                EncryptionKeyRecord.purpose == purpose,
                EncryptionKeyRecord.status == "active",
            )
        )
        previous_version = current.version if current is not None else None
        if current is not None:
            current.status = "decrypt_only"
            current.rotated_at = moment

        max_ver = (
            session.scalar(
                select(func.max(EncryptionKeyRecord.version)).where(
                    EncryptionKeyRecord.purpose == purpose
                )
            )
            or 0
        )
        new_version = max_ver + 1
        dek = os.urandom(_DEK_BYTES)
        wrapped, kek_ref = self._provider.wrap_key(dek)
        session.add(
            EncryptionKeyRecord(
                id=str(uuid4()),
                version=new_version,
                purpose=purpose,
                status="active",
                provider=self._provider.provider_name,
                kek_ref=kek_ref,
                wrapped_key=base64.b64encode(wrapped).decode("ascii"),
                created_at=moment,
                rotated_at=None,
                created_by=actor_email,
            )
        )
        session.flush()

        mfa_count = collector_count = live_count = 0
        if reencrypt and purpose == "secrets":
            mfa_count, collector_count, live_count = self._reencrypt_all_secrets(session)

        result = RotationResult(
            purpose=purpose,
            previous_version=previous_version,
            new_version=new_version,
            provider=self._provider.provider_name,
            kek_ref=kek_ref,
            mfa_reencrypted=mfa_count,
            collectors_reencrypted=collector_count,
            live_connections_reencrypted=live_count,
        )
        record(
            session,
            "key.rotated",
            target_type="encryption_key",
            target_id=f"{purpose}:v{new_version}",
            before={"version": previous_version} if previous_version is not None else None,
            after={
                "purpose": purpose,
                "version": new_version,
                "provider": self._provider.provider_name,
                "kek_ref": kek_ref,
                "mfa_reencrypted": mfa_count,
                "collectors_reencrypted": collector_count,
                "live_connections_reencrypted": live_count,
            },
        )
        return result

    def _reencrypt_all_secrets(self, session: Session) -> tuple[int, int, int]:
        """Re-encrypt every stored MFA secret, collector credential, and live connection
        credential across all organizations using the newly active DEK."""
        scope_session(session, None)
        box = self.secret_box(session)
        active = box.active_version

        mfa_count = 0
        for mfa_row in session.scalars(select(UserMfaRecord)).all():
            if envelope_version(mfa_row.secret_encrypted) == active:
                continue
            plain = box.open(mfa_row.secret_encrypted)
            if plain is not None:
                mfa_row.secret_encrypted = box.seal(plain)
                mfa_count += 1

        collector_count = 0
        for col_row in session.scalars(
            select(CollectorRecord).where(CollectorRecord.credential_sealed.is_not(None))
        ).all():
            sealed = col_row.credential_sealed
            if sealed is None or envelope_version(sealed) == active:
                continue
            plain = box.open(sealed)
            if plain is not None:
                col_row.credential_sealed = box.seal(plain)
                collector_count += 1

        live_count = 0
        for live_row in session.scalars(select(LiveConnectionRecord)).all():
            if envelope_version(live_row.credential_sealed) == active:
                continue
            plain = box.open(live_row.credential_sealed)
            if plain is not None:
                live_row.credential_sealed = box.seal(plain)
                live_count += 1

        session.flush()
        return mfa_count, collector_count, live_count

    def rewrap_keys(
        self,
        session: Session,
        *,
        source_providers: dict[str, KeyProvider] | None = None,
    ) -> int:
        """Re-wrap every non-retired DEK under the active KeyProvider/KEK without changing DEKs."""
        rows = session.scalars(
            select(EncryptionKeyRecord).where(
                EncryptionKeyRecord.status.in_(("active", "decrypt_only"))
            )
        ).all()
        rewrapped = 0
        target_ref = self._provider.active_key_ref()
        for row in rows:
            if row.provider == self._provider.provider_name and row.kek_ref == target_ref:
                continue
            src = (
                self._provider
                if row.provider == self._provider.provider_name
                else (source_providers or {}).get(row.provider)
            )
            if src is None:
                raise KmsError(
                    f"Cannot rewrap key {row.purpose}:v{row.version}: missing {row.provider} "
                    "source provider"
                )
            raw_dek = src.unwrap_key(base64.b64decode(row.wrapped_key.encode("ascii")), row.kek_ref)
            new_wrapped, new_ref = self._provider.wrap_key(raw_dek)
            row.provider = self._provider.provider_name
            row.kek_ref = new_ref
            row.wrapped_key = base64.b64encode(new_wrapped).decode("ascii")
            rewrapped += 1

        session.flush()
        record(
            session,
            "key.rewrapped",
            target_type="encryption_key",
            target_id=self._provider.active_key_ref(),
            after={
                "provider": self._provider.provider_name,
                "kek_ref": self._provider.active_key_ref(),
                "keys_rewrapped": rewrapped,
            },
        )
        return rewrapped

    def retire_key(self, session: Session, purpose: KeyPurpose, version: int) -> KeyMetadata:
        """Mark an unused ``decrypt_only`` DEK as ``retired``."""
        row = session.scalar(
            select(EncryptionKeyRecord).where(
                EncryptionKeyRecord.purpose == purpose,
                EncryptionKeyRecord.version == version,
            )
        )
        if row is None:
            raise NotFoundError(f"Key {purpose}:v{version} not found")
        if row.status == "active":
            raise ConflictError("Cannot retire the active key: rotate it first")
        if purpose == "secrets" and self._version_in_use(session, version):
            raise ConflictError(
                f"Key secrets:v{version} is still used by stored secrets; rotate with re-encrypt"
            )
        row.status = "retired"
        session.flush()
        return _meta(row)

    @staticmethod
    def _version_in_use(session: Session, version: int) -> bool:
        scope_session(session, None)
        for val in session.scalars(select(UserMfaRecord.secret_encrypted)).all():
            if envelope_version(val) == version:
                return True
        for cred in session.scalars(
            select(CollectorRecord.credential_sealed).where(
                CollectorRecord.credential_sealed.is_not(None)
            )
        ).all():
            if cred is not None and envelope_version(cred) == version:
                return True
        for val in session.scalars(select(LiveConnectionRecord.credential_sealed)).all():
            if envelope_version(val) == version:
                return True
        return False
