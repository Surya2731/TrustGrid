"""Envelope encryption, pluggable KMS/Vault key providers, and live key rotation (FND-21)."""

from trustgrid.crypto.envelope import (
    ENVELOPE_PREFIX,
    KeyringBox,
    decrypt_bytes,
    encrypt_bytes,
    envelope_version,
    is_envelope,
)
from trustgrid.crypto.manager import KeyManager, KeyMetadata, RotationResult
from trustgrid.crypto.providers import (
    AwsKmsKeyProvider,
    KeyProvider,
    KmsError,
    LocalKeyProvider,
    VaultTransitKeyProvider,
    provider_from_settings,
)

__all__ = [
    "AwsKmsKeyProvider",
    "ENVELOPE_PREFIX",
    "KeyManager",
    "KeyMetadata",
    "KeyProvider",
    "KeyringBox",
    "KmsError",
    "LocalKeyProvider",
    "RotationResult",
    "VaultTransitKeyProvider",
    "decrypt_bytes",
    "encrypt_bytes",
    "envelope_version",
    "is_envelope",
    "provider_from_settings",
]
