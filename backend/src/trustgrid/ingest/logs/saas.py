"""SaaS audit: the GitHub organization audit log (TEL-01). Fields follow GitHub's audit log event
schema; the export is a JSON list or one event per line."""

from typing import Any

from trustgrid.ingest.logs.base import (
    JsonLogParser,
    ParsedRecord,
    clean,
    dig,
    first,
    ip,
    required,
    stamp,
    text,
)
from trustgrid.schemas.event import SourceType

_TARGET_FIELDS = (
    ("repo", "repository"),
    ("team", "team"),
    ("user", "user"),
    ("org", "organization"),
)


class GitHubAuditParser(JsonLogParser):
    name = "github_audit"
    source_type = SourceType.SAAS_AUDIT
    description = "GitHub organization audit log export (JSON list or one event per line)"

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        target_type: str | None = None
        target_id: str | None = None
        for key, kind in _TARGET_FIELDS:
            value = text(item.get(key))
            if value:
                target_type, target_id = kind, value
                break
        return [
            ParsedRecord(
                line=line,
                source_type=self.source_type.value,
                timestamp=required(
                    stamp(item.get("@timestamp", item.get("created_at"))), "@timestamp"
                ),
                action=required(text(item.get("action")), "action"),
                actor_id=first(item.get("actor_id"), item.get("actor")),
                actor_name=text(item.get("actor")),
                target_type=target_type,
                target_id=target_id,
                src_ip=ip(item.get("actor_ip")),
                country=text(dig(item, "actor_location.country_code")),
                attributes=clean(
                    {
                        "event_id": item.get("_document_id"),
                        "org": item.get("org"),
                        "operation_type": item.get("operation_type"),
                        "programmatic_access": item.get("programmatic_access_type"),
                        "token_id": item.get("token_id"),
                        "transport": item.get("transport_protocol_name"),
                        "user_agent": item.get("user_agent"),
                    }
                ),
                raw=item,
            )
        ]
