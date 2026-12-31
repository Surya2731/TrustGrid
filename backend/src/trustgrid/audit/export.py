"""Incremental audit log export to customer SIEMs (webhook, JSONL file, pull stream) (FND-25)."""

import hashlib
import hmac
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgrid.auth.secret_box import box_for_session
from trustgrid.core.config import Settings
from trustgrid.core.errors import InvalidRequestError, NotFoundError
from trustgrid.core.logging import get_logger
from trustgrid.core.network import require_external_calls
from trustgrid.db.models import AuditExportTargetRecord, AuditRecord

log = get_logger("trustgrid.audit.export")

AUDIT_EXPORT_JOB_KIND = "audit_export"
ExportKind = Literal["webhook", "jsonl_file"]
ExportFormat = Literal["json", "cef"]
_SAFE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")

HttpPost = Callable[[str, bytes, dict[str, str]], tuple[int, str]]


@dataclass(frozen=True)
class AuditExportRunResult:
    target_id: str
    status: Literal["delivered", "noop", "failed"]
    exported: int
    last_seq: int
    error: str | None = None


def validate_export_destination(kind: ExportKind, destination: str, settings: Settings) -> str:
    """Validate webhook URL or safe relative filename for file export."""
    cleaned = destination.strip()
    if not cleaned:
        raise InvalidRequestError("Export destination cannot be empty")
    if kind == "webhook":
        parsed = urlparse(cleaned)
        allowed_schemes = ("https",) if settings.env == "prod" else ("https", "http")
        if parsed.scheme not in allowed_schemes or not parsed.netloc:
            raise InvalidRequestError(
                "Webhook URL must use https:// (http:// is allowed outside production)"
            )
        return cleaned
    if not _SAFE_FILENAME.fullmatch(cleaned) or ".." in cleaned:
        raise InvalidRequestError(
            "File export destination must be a plain filename without directory separators"
        )
    return cleaned


def format_entry_json(row: AuditRecord) -> dict[str, object]:
    """Serialize one audit row for SIEM ingestion, preserving its tamper-evident hash."""
    return {
        "seq": row.seq,
        "id": row.id,
        "occurred_at": row.occurred_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
        "organization_id": row.organization_id,
        "actor": {
            "id": row.actor_id,
            "email": row.actor_email,
            "role": row.actor_role,
        },
        "action": row.action,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "before": row.before,
        "after": row.after,
        "request_id": row.request_id,
        "hash": row.hash,
    }


def _cef_header_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _cef_ext_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("\n", "\\n").replace("\r", "")


def format_entry_cef(row: AuditRecord) -> str:
    """Format one audit row as ArcSight Common Event Format (CEF:0)."""
    action = _cef_header_escape(row.action)
    severity = 7 if row.action.endswith(("failed_attempt", "deleted", "purged", "rotated")) else 3
    rt_ms = int(row.occurred_at.astimezone(UTC).timestamp() * 1000)
    ext_parts = [
        f"externalId={row.seq}",
        f"rt={rt_ms}",
        f"suser={_cef_ext_escape(row.actor_email or row.actor_role)}",
        f"sproc={_cef_ext_escape(row.actor_role)}",
        f"cs1Label=targetType cs1={_cef_ext_escape(row.target_type or '')}",
        f"cs2Label=targetId cs2={_cef_ext_escape(row.target_id or '')}",
        f"cs3Label=entryHash cs3={_cef_ext_escape(row.hash)}",
    ]
    if row.organization_id:
        ext_parts.append(f"cs4Label=organizationId cs4={_cef_ext_escape(row.organization_id)}")
    if row.request_id:
        ext_parts.append(f"cs5Label=requestId cs5={_cef_ext_escape(row.request_id)}")
    return f"CEF:0|TRUSTGRID|Platform|1.0|{action}|{action}|{severity}|{' '.join(ext_parts)}"


def sign_payload(body: bytes, secret: str) -> str:
    """Compute HMAC-SHA256 webhook signature header value."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _default_http_post(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, str]:
    response = httpx.post(url, content=body, headers=headers, timeout=10.0)
    return response.status_code, response.text[:300]


def _pending_entries(
    session: Session, organization_id: str, since_seq: int, limit: int
) -> list[AuditRecord]:
    return list(
        session.scalars(
            select(AuditRecord)
            .where(
                AuditRecord.organization_id == organization_id,
                AuditRecord.seq > since_seq,
            )
            .order_by(AuditRecord.seq.asc())
            .limit(limit)
        ).all()
    )


def stream_audit_entries(
    session: Session,
    organization_id: str | None,
    *,
    since_seq: int = 0,
    fmt: ExportFormat = "json",
    limit: int = 1000,
) -> tuple[str, int, int]:
    """Build a pull-export payload (NDJSON or CEF) for incremental SIEM polling.

    Returns ``(body_text, count, last_seq)``.
    """
    where = [AuditRecord.seq > since_seq]
    if organization_id is not None:
        where.append(AuditRecord.organization_id == organization_id)
    rows = list(
        session.scalars(
            select(AuditRecord).where(*where).order_by(AuditRecord.seq.asc()).limit(limit)
        ).all()
    )
    if not rows:
        return "", 0, since_seq
    if fmt == "cef":
        lines = [format_entry_cef(row) for row in rows]
    else:
        lines = [json.dumps(format_entry_json(row), separators=(",", ":")) for row in rows]
    return "\n".join(lines) + "\n", len(rows), rows[-1].seq


def _export_file_path(settings: Settings, organization_id: str, filename: str) -> Path:
    root = (settings.data_dir / "audit-exports" / organization_id).resolve()
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    target = (root / filename).resolve()
    if not target.is_relative_to(root):
        raise InvalidRequestError("Invalid export file destination")
    return target


def deliver_audit_export(
    session: Session,
    settings: Settings,
    target_id: str,
    *,
    limit: int = 500,
    http_post: HttpPost | None = None,
) -> AuditExportRunResult:
    """Deliver all unexported audit entries for one target, advancing cursor only on success."""
    target = session.scalar(
        select(AuditExportTargetRecord).where(AuditExportTargetRecord.id == target_id)
    )
    if target is None:
        raise NotFoundError("Audit export target not found")

    rows = _pending_entries(session, target.organization_id, target.last_seq, limit)
    if not rows:
        return AuditExportRunResult(
            target_id=target.id,
            status="noop",
            exported=0,
            last_seq=target.last_seq,
        )

    new_last_seq = rows[-1].seq
    now = datetime.now(UTC)

    if target.format == "cef":
        payload_bytes = ("\n".join(format_entry_cef(r) for r in rows) + "\n").encode("utf-8")
        content_type = "text/plain; charset=utf-8"
    else:
        body_obj = {
            "organization_id": target.organization_id,
            "format": "json",
            "count": len(rows),
            "last_seq": new_last_seq,
            "entries": [format_entry_json(r) for r in rows],
        }
        payload_bytes = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
        content_type = "application/json"

    if target.kind == "jsonl_file":
        dest = _export_file_path(settings, target.organization_id, target.url)
        lines = (
            [format_entry_cef(r) for r in rows]
            if target.format == "cef"
            else [json.dumps(format_entry_json(r), separators=(",", ":")) for r in rows]
        )
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        target.last_seq = new_last_seq
        target.last_exported_at = now
        target.last_error = None
        target.updated_at = now
        session.flush()
        return AuditExportRunResult(
            target_id=target.id,
            status="delivered",
            exported=len(rows),
            last_seq=new_last_seq,
        )

    # Webhook delivery: strictly gated by TRUSTGRID_ALLOW_EXTERNAL_CALLS.
    require_external_calls(settings, "audit_export_webhook")
    headers: dict[str, str] = {
        "Content-Type": content_type,
        "X-TrustGrid-Organization": target.organization_id,
        "X-TrustGrid-Batch-Last-Seq": str(new_last_seq),
    }
    if target.secret_sealed:
        signing_secret = box_for_session(session, settings).open(target.secret_sealed)
        if signing_secret is not None:
            headers["X-TrustGrid-Signature"] = sign_payload(payload_bytes, signing_secret)

    poster = http_post or _default_http_post
    try:
        status_code, body_preview = poster(target.url, payload_bytes, headers)
    except Exception as err:  # noqa: BLE001 - capture transport errors cleanly without advancing cursor
        msg = f"{type(err).__name__}: {err}"[:500]
        target.last_error = msg
        target.updated_at = now
        session.flush()
        log.warning("audit_export_failed", target_id=target.id, error=type(err).__name__)
        return AuditExportRunResult(
            target_id=target.id,
            status="failed",
            exported=0,
            last_seq=target.last_seq,
            error=msg,
        )

    if not (200 <= status_code < 300):
        msg = f"HTTP {status_code}: {body_preview}"[:500]
        target.last_error = msg
        target.updated_at = now
        session.flush()
        log.warning("audit_export_rejected", target_id=target.id, status_code=status_code)
        return AuditExportRunResult(
            target_id=target.id,
            status="failed",
            exported=0,
            last_seq=target.last_seq,
            error=msg,
        )

    target.last_seq = new_last_seq
    target.last_exported_at = now
    target.last_error = None
    target.updated_at = now
    session.flush()
    log.info(
        "audit_export_delivered",
        target_id=target.id,
        organization_id=target.organization_id,
        exported=len(rows),
        last_seq=new_last_seq,
    )
    return AuditExportRunResult(
        target_id=target.id,
        status="delivered",
        exported=len(rows),
        last_seq=new_last_seq,
    )
