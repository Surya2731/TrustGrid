"""Pluggable Key Encryption Key (KEK) providers: Local, HashiCorp Vault Transit, AWS KMS (FND-21).

Every provider implements ``wrap_key`` and ``unwrap_key`` over 32-byte Data Encryption Keys (DEKs).
Network providers (Vault Transit and AWS KMS) require ``TRUSTGRID_ALLOW_EXTERNAL_CALLS=true``
(respecting FND-11 real-data mode) and accept an injectable ``http_call`` transport so tests
verify real request formatting and SigV4/token headers offline without hitting external networks.
"""

import base64
import hashlib
import hmac
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from trustgrid.core.config import Settings
from trustgrid.core.network import require_external_calls

_LOCAL_NONCE_BYTES = 12
_LOCAL_AAD = b"trustgrid-kek-v1"
_HTTP_TIMEOUT = 10.0


class KmsError(RuntimeError):
    """Raised when a key provider cannot wrap or unwrap a data encryption key."""


@dataclass(frozen=True)
class HttpResult:
    status: int
    body: bytes


HttpCall = Callable[[str, str, dict[str, str], bytes, float], HttpResult]


def _default_http_call(
    method: str, url: str, headers: dict[str, str], body: bytes, timeout: float
) -> HttpResult:
    if not url.startswith(("https://", "http://")):
        raise KmsError("KMS endpoint must use http:// or https://")
    req = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # nosec B310
            return HttpResult(status=int(resp.status), body=resp.read())
    except urllib.error.HTTPError as err:
        return HttpResult(status=int(err.code), body=err.read())
    except OSError as err:
        raise KmsError(f"KMS network error: {type(err).__name__}") from None


class KeyProvider(Protocol):
    provider_name: str

    def active_key_ref(self) -> str: ...

    def wrap_key(self, plaintext_dek: bytes, key_ref: str | None = None) -> tuple[bytes, str]: ...

    def unwrap_key(self, wrapped_dek: bytes, key_ref: str) -> bytes: ...


def _derive_aes_key(raw_secret: bytes) -> bytes:
    return hashlib.sha256(b"trustgrid-kek-derive-v1:" + raw_secret).digest()


def _key_fingerprint(raw_secret: bytes) -> str:
    return hashlib.sha256(b"trustgrid-kek-id-v1:" + raw_secret).hexdigest()[:12]


class LocalKeyProvider:
    """Wraps DEKs locally with AES-256-GCM using the configured master key (plus optional
    previous keys for zero-downtime local master-key rotation)."""

    provider_name = "local"

    def __init__(self, active_secret: bytes, previous_secrets: list[bytes] | None = None) -> None:
        self._active_id = _key_fingerprint(active_secret)
        self._active_ref = f"local:{self._active_id}"
        self._keys: dict[str, bytes] = {self._active_ref: _derive_aes_key(active_secret)}
        for prev in previous_secrets or []:
            ref = f"local:{_key_fingerprint(prev)}"
            self._keys.setdefault(ref, _derive_aes_key(prev))

    def active_key_ref(self) -> str:
        return self._active_ref

    def wrap_key(self, plaintext_dek: bytes, key_ref: str | None = None) -> tuple[bytes, str]:
        ref = key_ref or self._active_ref
        kek = self._keys.get(ref)
        if kek is None:
            raise KmsError(f"Unknown local key reference: {ref}")
        nonce = os.urandom(_LOCAL_NONCE_BYTES)
        ct = AESGCM(kek).encrypt(nonce, plaintext_dek, _LOCAL_AAD + ref.encode())
        return nonce + ct, ref

    def unwrap_key(self, wrapped_dek: bytes, key_ref: str) -> bytes:
        if len(wrapped_dek) <= _LOCAL_NONCE_BYTES:
            raise KmsError("Wrapped DEK is truncated")
        nonce, ct = wrapped_dek[:_LOCAL_NONCE_BYTES], wrapped_dek[_LOCAL_NONCE_BYTES:]
        candidates = [key_ref] if key_ref in self._keys else list(self._keys.keys())
        for ref in candidates:
            try:
                return AESGCM(self._keys[ref]).decrypt(nonce, ct, _LOCAL_AAD + ref.encode())
            except InvalidTag:
                continue
        raise KmsError(f"Could not unwrap DEK with local key reference {key_ref}")


class VaultTransitKeyProvider:
    """HashiCorp Vault / OpenBao Transit Secrets Engine KEK provider."""

    provider_name = "vault"

    def __init__(
        self,
        settings: Settings,
        *,
        http_call: HttpCall | None = None,
    ) -> None:
        self._settings = settings
        self._http = http_call or _default_http_call
        if not settings.kms_vault_url or not settings.kms_key_id or not settings.kms_vault_token:
            raise KmsError(
                "Vault KMS requires TRUSTGRID_KMS_VAULT_URL, TRUSTGRID_KMS_KEY_ID, and "
                "TRUSTGRID_KMS_VAULT_TOKEN"
            )
        self._base_url = settings.kms_vault_url.rstrip("/")
        self._mount = settings.kms_vault_mount.strip("/")
        self._key_name = settings.kms_key_id.strip()
        self._token = settings.kms_vault_token.get_secret_value()
        self._namespace = settings.kms_vault_namespace

    def active_key_ref(self) -> str:
        return f"vault:{self._mount}/{self._key_name}"

    def _headers(self) -> dict[str, str]:
        headers = {
            "X-Vault-Token": self._token,
            "Content-Type": "application/json",
        }
        if self._namespace:
            headers["X-Vault-Namespace"] = self._namespace
        return headers

    def _parse_key_ref(self, key_ref: str) -> tuple[str, str]:
        raw = key_ref.removeprefix("vault:")
        if "/" in raw:
            mount, key_name = raw.split("/", 1)
            return mount, key_name
        return self._mount, raw or self._key_name

    def wrap_key(self, plaintext_dek: bytes, key_ref: str | None = None) -> tuple[bytes, str]:
        require_external_calls(self._settings, "Vault Transit key wrap")
        ref = key_ref or self.active_key_ref()
        mount, key_name = self._parse_key_ref(ref)
        url = f"{self._base_url}/v1/{mount}/encrypt/{key_name}"
        payload = json.dumps({"plaintext": base64.b64encode(plaintext_dek).decode()}).encode()
        res = self._http("POST", url, self._headers(), payload, _HTTP_TIMEOUT)
        if res.status != 200:
            raise KmsError(f"Vault Transit encrypt failed with HTTP {res.status}")
        try:
            data = json.loads(res.body.decode())
            ciphertext = str(data["data"]["ciphertext"])
        except (ValueError, KeyError, TypeError) as err:
            raise KmsError("Unexpected Vault Transit encrypt response") from err
        return ciphertext.encode("utf-8"), ref

    def unwrap_key(self, wrapped_dek: bytes, key_ref: str) -> bytes:
        require_external_calls(self._settings, "Vault Transit key unwrap")
        mount, key_name = self._parse_key_ref(key_ref)
        url = f"{self._base_url}/v1/{mount}/decrypt/{key_name}"
        payload = json.dumps({"ciphertext": wrapped_dek.decode("utf-8")}).encode()
        res = self._http("POST", url, self._headers(), payload, _HTTP_TIMEOUT)
        if res.status != 200:
            raise KmsError(f"Vault Transit decrypt failed with HTTP {res.status}")
        try:
            data = json.loads(res.body.decode())
            plaintext_b64 = str(data["data"]["plaintext"])
            return base64.b64decode(plaintext_b64)
        except (ValueError, KeyError, TypeError) as err:
            raise KmsError("Unexpected Vault Transit decrypt response") from err


def _sigv4_headers(
    *,
    method: str,
    url: str,
    region: str,
    service: str,
    access_key: str,
    secret_key: str,
    target: str,
    body: bytes,
    now: datetime | None = None,
) -> dict[str, str]:
    """Build AWS Signature Version 4 headers for JSON-RPC 1.1 KMS calls."""
    moment = now or datetime.now(UTC)
    amz_date = moment.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = moment.strftime("%Y%m%d")
    parsed = urllib.parse.urlsplit(url)
    host = parsed.netloc
    canonical_uri = parsed.path or "/"
    payload_hash = hashlib.sha256(body).hexdigest()
    content_type = "application/x-amz-json-1.1"

    canonical_headers = (
        f"content-type:{content_type}\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-target:{target}\n"
    )
    signed_headers = "content-type;host;x-amz-date;x-amz-target"
    canonical_request = "\n".join(
        [method, canonical_uri, parsed.query, canonical_headers, signed_headers, payload_hash]
    )
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode()).hexdigest(),
        ]
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    k_date = _sign(f"AWS4{secret_key}".encode(), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    k_signing = _sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "Content-Type": content_type,
        "Host": host,
        "X-Amz-Date": amz_date,
        "X-Amz-Target": target,
        "Authorization": authorization,
    }


class AwsKmsKeyProvider:
    """AWS KMS KEK provider using SigV4-signed JSON-RPC Encrypt/Decrypt calls."""

    provider_name = "aws_kms"

    def __init__(
        self,
        settings: Settings,
        *,
        http_call: HttpCall | None = None,
    ) -> None:
        self._settings = settings
        self._http = http_call or _default_http_call
        if (
            not settings.kms_key_id
            or not settings.kms_aws_access_key_id
            or not settings.kms_aws_secret_access_key
        ):
            raise KmsError(
                "AWS KMS requires TRUSTGRID_KMS_KEY_ID, TRUSTGRID_KMS_AWS_ACCESS_KEY_ID, and "
                "TRUSTGRID_KMS_AWS_SECRET_ACCESS_KEY"
            )
        self._region = settings.kms_aws_region
        self._key_id = settings.kms_key_id
        self._access_key = settings.kms_aws_access_key_id.get_secret_value()
        self._secret_key = settings.kms_aws_secret_access_key.get_secret_value()
        self._endpoint = (
            settings.kms_aws_endpoint.rstrip("/")
            if settings.kms_aws_endpoint
            else f"https://kms.{self._region}.amazonaws.com"
        )

    def active_key_ref(self) -> str:
        return f"aws_kms:{self._key_id}"

    def _call(self, operation: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload).encode()
        headers = _sigv4_headers(
            method="POST",
            url=f"{self._endpoint}/",
            region=self._region,
            service="kms",
            access_key=self._access_key,
            secret_key=self._secret_key,
            target=f"TrentService.{operation}",
            body=body,
        )
        res = self._http("POST", f"{self._endpoint}/", headers, body, _HTTP_TIMEOUT)
        if res.status != 200:
            raise KmsError(f"AWS KMS {operation} failed with HTTP {res.status}")
        try:
            parsed: dict[str, Any] = json.loads(res.body.decode())
            return parsed
        except ValueError as err:
            raise KmsError(f"Unexpected AWS KMS {operation} response") from err

    def wrap_key(self, plaintext_dek: bytes, key_ref: str | None = None) -> tuple[bytes, str]:
        require_external_calls(self._settings, "AWS KMS key wrap")
        ref = key_ref or self.active_key_ref()
        key_id = ref.removeprefix("aws_kms:")
        data = self._call(
            "Encrypt",
            {
                "KeyId": key_id,
                "Plaintext": base64.b64encode(plaintext_dek).decode(),
                "EncryptionContext": {"app": "trustgrid"},
            },
        )
        try:
            blob = base64.b64decode(str(data["CiphertextBlob"]))
            resolved_id = str(data.get("KeyId") or key_id)
        except (ValueError, KeyError) as err:
            raise KmsError("Unexpected AWS KMS Encrypt response") from err
        return blob, f"aws_kms:{resolved_id}"

    def unwrap_key(self, wrapped_dek: bytes, key_ref: str) -> bytes:
        require_external_calls(self._settings, "AWS KMS key unwrap")
        key_id = key_ref.removeprefix("aws_kms:")
        data = self._call(
            "Decrypt",
            {
                "KeyId": key_id,
                "CiphertextBlob": base64.b64encode(wrapped_dek).decode(),
                "EncryptionContext": {"app": "trustgrid"},
            },
        )
        try:
            return base64.b64decode(str(data["Plaintext"]))
        except (ValueError, KeyError) as err:
            raise KmsError("Unexpected AWS KMS Decrypt response") from err


def _local_master_secret(settings: Settings) -> bytes:
    if settings.mfa_encryption_key is not None:
        return settings.mfa_encryption_key.get_secret_value().encode()
    derived = hashlib.sha256(b"trustgrid-mfa-v1:" + settings.jwt_secret.get_secret_value().encode())
    return base64.urlsafe_b64encode(derived.digest())


def provider_from_settings(settings: Settings, *, http_call: HttpCall | None = None) -> KeyProvider:
    """Instantiate the configured KeyProvider (local, vault, or aws_kms)."""
    if settings.kms_provider == "vault":
        return VaultTransitKeyProvider(settings, http_call=http_call)
    if settings.kms_provider == "aws_kms":
        return AwsKmsKeyProvider(settings, http_call=http_call)
    previous = [k.get_secret_value().encode() for k in settings.kms_previous_keys]
    return LocalKeyProvider(_local_master_secret(settings), previous)
