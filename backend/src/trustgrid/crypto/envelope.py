"""Versioned AES-256-GCM envelope encryption for text secrets and binary backups (FND-21).

Text format:   ``tgk:v{version}:{urlsafe_b64(nonce_12 || ciphertext || tag_16)}``
Binary format: ``TGENC1`` (6B) || version (uint32 BE) || nonce (12B) || ciphertext || tag (16B)

``KeyringBox`` is drop-in compatible with ``SecretBox``:
  * ``seal(text)`` encrypts with the active versioned DEK (``tgk:v{active}:...``).
  * ``open(sealed)`` decrypts ``tgk:v{N}:...`` using DEK version ``N`` AND falls back to the
    legacy Fernet box for pre-FND-21 ciphertexts so zero existing secrets break on upgrade.
  * ``mac(text)`` delegates to the stable legacy MAC key so recovery-code and sign-in hashes stay
    valid across DEK rotations.
"""

import base64
import struct
from collections.abc import Mapping
from os import urandom

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from trustgrid.auth.secret_box import SecretBox

ENVELOPE_PREFIX = "tgk:v"
_NONCE_BYTES = 12
BINARY_MAGIC = b"TGENC1"
_BINARY_MAGIC = BINARY_MAGIC
_HEADER_FMT = ">6sI"
_HEADER_SIZE = struct.calcsize(_HEADER_FMT)


def is_envelope(value: str) -> bool:
    return value.startswith(ENVELOPE_PREFIX)


def envelope_version(value: str) -> int | None:
    """Return the DEK version of a versioned text ciphertext, or None if legacy Fernet."""
    if not value.startswith(ENVELOPE_PREFIX):
        return None
    rest = value[len(ENVELOPE_PREFIX) :]
    ver_str, sep, _payload = rest.partition(":")
    if not sep or not ver_str.isdigit():
        return None
    return int(ver_str)


def encrypt_bytes(data: bytes, dek: bytes, version: int, *, aad: bytes = b"") -> bytes:
    """Encrypt arbitrary bytes with AES-256-GCM and a self-describing version header."""
    nonce = urandom(_NONCE_BYTES)
    header = struct.pack(_HEADER_FMT, _BINARY_MAGIC, version)
    ct = AESGCM(dek).encrypt(nonce, data, header + aad)
    return header + nonce + ct


def binary_envelope_version(blob: bytes) -> int | None:
    if len(blob) < _HEADER_SIZE or blob[:6] != _BINARY_MAGIC:
        return None
    _magic, version = struct.unpack(_HEADER_FMT, blob[:_HEADER_SIZE])
    return int(version)


def decrypt_bytes(blob: bytes, keys_by_version: Mapping[int, bytes], *, aad: bytes = b"") -> bytes:
    """Decrypt bytes produced by ``encrypt_bytes``.

    Raises ValueError on tampering or missing key.
    """
    if len(blob) < _HEADER_SIZE + _NONCE_BYTES + 16:
        raise ValueError("Encrypted payload is truncated")
    magic, version = struct.unpack(_HEADER_FMT, blob[:_HEADER_SIZE])
    if magic != _BINARY_MAGIC:
        raise ValueError("Not a TRUSTGRID encrypted archive")
    dek = keys_by_version.get(version)
    if dek is None:
        raise ValueError(f"Encryption key version {version} is not available")
    header = blob[:_HEADER_SIZE]
    nonce = blob[_HEADER_SIZE : _HEADER_SIZE + _NONCE_BYTES]
    ct = blob[_HEADER_SIZE + _NONCE_BYTES :]
    try:
        return AESGCM(dek).decrypt(nonce, ct, header + aad)
    except InvalidTag:
        raise ValueError(
            "Encrypted payload failed authentication (wrong key or tampered)"
        ) from None


class KeyringBox(SecretBox):
    """Multi-version envelope-encrypted SecretBox with seamless legacy Fernet fallback."""

    def __init__(
        self,
        *,
        active_version: int,
        keys_by_version: Mapping[int, bytes],
        legacy_box: SecretBox,
    ) -> None:
        self._active_version = active_version
        self._keys: dict[int, bytes] = dict(keys_by_version)
        self._legacy = legacy_box

    @property
    def active_version(self) -> int:
        return self._active_version

    def seal(self, text: str) -> str:
        dek = self._keys[self._active_version]
        nonce = urandom(_NONCE_BYTES)
        aad = f"tgk:v{self._active_version}".encode()
        ct = AESGCM(dek).encrypt(nonce, text.encode("utf-8"), aad)
        token = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
        return f"{ENVELOPE_PREFIX}{self._active_version}:{token}"

    def open(self, sealed: str) -> str | None:
        version = envelope_version(sealed)
        if version is None:
            return self._legacy.open(sealed)
        dek = self._keys.get(version)
        if dek is None:
            return None
        prefix = f"{ENVELOPE_PREFIX}{version}:"
        token = sealed[len(prefix) :]
        try:
            raw = base64.urlsafe_b64decode(token.encode("ascii"))
            if len(raw) <= _NONCE_BYTES:
                return None
            nonce, ct = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
            aad = f"tgk:v{version}".encode()
            return AESGCM(dek).decrypt(nonce, ct, aad).decode("utf-8")
        except (ValueError, InvalidTag, UnicodeDecodeError):
            return None

    def mac(self, text: str) -> str:
        return self._legacy.mac(text)
