"""S3-compatible (AWS SigV4) and local filesystem object store backends (PLT-15)."""

import hashlib
import hmac
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from urllib.parse import quote, urlencode, urlparse

# DTD/entity declarations are rejected before parsing ListBucketResult XML.
from xml.etree import ElementTree as ET  # nosec B405

import httpx

from trustgrid.core.config import Settings
from trustgrid.core.errors import ConfigError, NotFoundError
from trustgrid.core.network import require_external_calls

HttpCall = Callable[[str, str, bytes, dict[str, str]], tuple[int, bytes]]
_FORBIDDEN_XML = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


class ObjectStorageError(RuntimeError):
    """Raised when an object store operation fails."""


class ObjectStore(Protocol):
    backend_name: str
    bucket_name: str | None

    def put(
        self, key: str, data: bytes, *, content_type: str = "application/octet-stream"
    ) -> None: ...

    def get(self, key: str) -> bytes: ...

    def delete(self, key: str) -> bool: ...

    def exists(self, key: str) -> bool: ...

    def list_prefix(self, prefix: str) -> list[str]: ...


class LocalObjectStore:
    """Path-traversal-safe local filesystem object store (mode 0600 files, 0700 dirs)."""

    backend_name = "local"
    bucket_name: str | None = None

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        os.chmod(self._root, 0o700)

    def _resolve(self, key: str) -> Path:
        cleaned = key.lstrip("/")
        if not cleaned or ".." in Path(cleaned).parts:
            raise ObjectStorageError("Invalid object key")
        target = (self._root / cleaned).resolve()
        if not target.is_relative_to(self._root):
            raise ObjectStorageError("Object key escapes storage root")
        return target

    def put(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> None:
        _ = content_type
        target = self._resolve(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(target.parent, 0o700)
        tmp = target.with_suffix(target.suffix + f".tmp.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise

    def get(self, key: str) -> bytes:
        target = self._resolve(key)
        if not target.is_file():
            raise NotFoundError("Raw log object not found in storage")
        return target.read_bytes()

    def delete(self, key: str) -> bool:
        target = self._resolve(key)
        if not target.is_file():
            return False
        target.unlink(missing_ok=True)
        return True

    def exists(self, key: str) -> bool:
        return self._resolve(key).is_file()

    def list_prefix(self, prefix: str) -> list[str]:
        cleaned = prefix.lstrip("/")
        results: list[str] = []
        for path in sorted(self._root.rglob("*")):
            if path.is_file():
                rel = path.relative_to(self._root).as_posix()
                if rel.startswith(cleaned):
                    results.append(rel)
        return results


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_headers(
    *,
    method: str,
    url: str,
    payload: bytes,
    region: str,
    access_key: str,
    secret_key: str,
    extra_headers: dict[str, str] | None = None,
    now: datetime | None = None,
) -> dict[str, str]:
    """Build AWS Signature Version 4 signed headers for an S3 REST request."""
    moment = now or datetime.now(UTC)
    amz_date = moment.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = moment.strftime("%Y%m%d")
    parsed = urlparse(url)
    host = parsed.netloc
    canonical_uri = quote(parsed.path or "/", safe="/-_.~")
    canonical_querystring = parsed.query
    payload_hash = hashlib.sha256(payload).hexdigest()

    headers: dict[str, str] = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if extra_headers:
        for k, v in extra_headers.items():
            headers[k.lower()] = v.strip()

    sorted_keys = sorted(headers.keys())
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "s3")
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = {k: v for k, v in headers.items() if k != "host"}
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return out


def _default_http_call(
    method: str, url: str, body: bytes, headers: dict[str, str]
) -> tuple[int, bytes]:
    resp = httpx.request(method, url, content=body, headers=headers, timeout=15.0)
    return resp.status_code, resp.content


class S3ObjectStore:
    """Zero-boto3 AWS SigV4 S3-compatible object store (AWS S3, MinIO, R2, Ceph)."""

    backend_name = "s3"

    def __init__(
        self,
        settings: Settings,
        *,
        http_call: HttpCall | None = None,
    ) -> None:
        if not settings.s3_bucket:
            raise ConfigError("TRUSTGRID_S3_BUCKET is required when raw_log_backend=s3")
        if not settings.s3_access_key_id or not settings.s3_secret_access_key:
            raise ConfigError(
                "TRUSTGRID_S3_ACCESS_KEY_ID and TRUSTGRID_S3_SECRET_ACCESS_KEY are required for S3"
            )
        self._settings = settings
        self.bucket_name: str | None = settings.s3_bucket
        self._bucket = settings.s3_bucket
        self._region = settings.s3_region
        self._endpoint = (
            settings.s3_endpoint_url.rstrip("/")
            if settings.s3_endpoint_url
            else f"https://s3.{settings.s3_region}.amazonaws.com"
        )
        self._access_key = settings.s3_access_key_id
        self._secret_key = settings.s3_secret_access_key.get_secret_value()
        self._http = http_call or _default_http_call

    def _object_url(self, key: str) -> str:
        cleaned = key.lstrip("/")
        if not cleaned or ".." in Path(cleaned).parts:
            raise ObjectStorageError("Invalid S3 object key")
        return f"{self._endpoint}/{self._bucket}/{quote(cleaned, safe='/-_.~')}"

    def _send(
        self,
        method: str,
        url: str,
        payload: bytes = b"",
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        require_external_calls(self._settings, "s3_object_storage")
        headers = _sigv4_headers(
            method=method,
            url=url,
            payload=payload,
            region=self._region,
            access_key=self._access_key,
            secret_key=self._secret_key,
            extra_headers=extra_headers,
        )
        return self._http(method, url, payload, headers)

    def put(self, key: str, data: bytes, *, content_type: str = "application/octet-stream") -> None:
        status, body = self._send(
            "PUT", self._object_url(key), data, extra_headers={"Content-Type": content_type}
        )
        if not (200 <= status < 300):
            raise ObjectStorageError(f"S3 PUT failed with HTTP {status}: {body[:200]!r}")

    def get(self, key: str) -> bytes:
        status, body = self._send("GET", self._object_url(key))
        if status == 404:
            raise NotFoundError("Raw log object not found in S3")
        if not (200 <= status < 300):
            raise ObjectStorageError(f"S3 GET failed with HTTP {status}")
        return body

    def delete(self, key: str) -> bool:
        status, _body = self._send("DELETE", self._object_url(key))
        if status == 404:
            return False
        if not (200 <= status < 300):
            raise ObjectStorageError(f"S3 DELETE failed with HTTP {status}")
        return True

    def exists(self, key: str) -> bool:
        status, _body = self._send("HEAD", self._object_url(key))
        return 200 <= status < 300

    def list_prefix(self, prefix: str) -> list[str]:
        qs = urlencode(sorted([("list-type", "2"), ("prefix", prefix.lstrip("/"))]))
        url = f"{self._endpoint}/{self._bucket}?{qs}"
        status, body = self._send("GET", url)
        if not (200 <= status < 300):
            raise ObjectStorageError(f"S3 LIST failed with HTTP {status}")
        text = body.decode("utf-8", errors="replace")
        if _FORBIDDEN_XML.search(text):
            raise ObjectStorageError("S3 response contained disallowed XML declarations")
        root = ET.fromstring(text)  # noqa: S314  # nosec B314
        keys: list[str] = []
        for elem in root.iter():
            if elem.tag.endswith("Key") and elem.text:
                keys.append(elem.text)
        return sorted(keys)


def object_store_from_settings(
    settings: Settings, *, http_call: HttpCall | None = None
) -> ObjectStore:
    if settings.raw_log_backend == "s3":
        return S3ObjectStore(settings, http_call=http_call)
    return LocalObjectStore(settings.data_dir / "raw-logs")
