"""Protects stored authenticator-app secrets and recovery codes.

Secrets are encrypted (Fernet: AES-128-CBC with an HMAC) with a key from configuration, so a copy
of the database file alone does not reveal them. Recovery codes are stored only as a keyed hash.
"""

import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from trustgrid.core.config import Settings


class SecretBox:
    def __init__(self, key: bytes) -> None:
        self._fernet = Fernet(key)
        self._mac_key = hashlib.sha256(b"trustgrid-mac-v1:" + key).digest()

    def seal(self, text: str) -> str:
        return self._fernet.encrypt(text.encode()).decode()

    def open(self, sealed: str) -> str | None:
        """The original text, or None if the value was changed or sealed with another key."""
        try:
            return self._fernet.decrypt(sealed.encode()).decode()
        except (InvalidToken, ValueError):
            return None

    def mac(self, text: str) -> str:
        """A keyed one-way hash, for values that are only ever compared (recovery codes)."""
        return hmac.new(self._mac_key, text.encode(), hashlib.sha256).hexdigest()


def box_from_settings(settings: Settings) -> SecretBox:
    configured = settings.mfa_encryption_key
    if configured is not None:
        return SecretBox(configured.get_secret_value().encode())
    # dev and test only (production refuses to start without a key): tied to the JWT secret
    derived = hashlib.sha256(b"trustgrid-mfa-v1:" + settings.jwt_secret.get_secret_value().encode())
    return SecretBox(base64.urlsafe_b64encode(derived.digest()))


def box_for_session(session: Session, settings: Settings) -> SecretBox:
    """Return a versioned KeyringBox backed by ``encryption_keys`` (FND-21) when managed keys
    exist or KMS is active; otherwise returns the legacy Fernet box with zero overhead."""
    from trustgrid.crypto.manager import KeyManager
    from trustgrid.db.models import EncryptionKeyRecord

    has_keys = (
        session.query(EncryptionKeyRecord.id).filter_by(purpose="secrets").first() is not None
    )
    if has_keys or settings.kms_provider != "local":
        return KeyManager(settings).secret_box(session)
    return box_from_settings(settings)
