"""Endpoint: Microsoft Sysmon events as JSON (TEL-01). Sysmon's own field names (EventID, UtcTime,
Image, CommandLine, ...) are read from a flat record, from a Winlogbeat record
(`winlog.event_data`), or from an object with an `EventData` map."""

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

_ACTIONS = {
    1: "process_create",
    3: "network_connection",
    5: "process_terminate",
    7: "image_load",
    8: "create_remote_thread",
    10: "process_access",
    11: "file_create",
    12: "registry_event",
    13: "registry_event",
    14: "registry_event",
    15: "file_create_stream_hash",
    22: "dns_query",
    23: "file_delete",
    25: "process_tampering",
}


class SysmonParser(JsonLogParser):
    name = "sysmon"
    source_type = SourceType.ENDPOINT
    description = "Windows Sysmon events as JSON (flat, Winlogbeat or EventData form)"

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        data = next(
            (
                found
                for found in (dig(item, "winlog.event_data"), item.get("EventData"), item)
                if isinstance(found, dict)
            ),
            item,
        )
        raw_id = first(dig(item, "winlog.event_id"), item.get("EventID"), item.get("event_id"))
        try:
            event_id = int(required(raw_id, "EventID"))
        except ValueError:
            required(None, "EventID")
            return []
        when = required(
            stamp(first(data.get("UtcTime"), item.get("@timestamp"), item.get("TimeCreated"))),
            "UtcTime",
        )
        target_type, target_id = self._target(event_id, data)
        user = text(data.get("User"))
        return [
            ParsedRecord(
                line=line,
                source_type=self.source_type.value,
                timestamp=when,
                action=_ACTIONS.get(event_id, f"sysmon_event_{event_id}"),
                actor_id=user,
                actor_name=user,
                target_type=target_type,
                target_id=target_id,
                src_ip=ip(data.get("SourceIp")),
                device_id=first(
                    item.get("Computer"), dig(item, "winlog.computer_name"), dig(item, "host.name")
                ),
                attributes=clean(
                    {
                        "event_id": event_id,
                        "process_id": data.get("ProcessId"),
                        "process_guid": data.get("ProcessGuid"),
                        "image": data.get("Image"),
                        "command_line": data.get("CommandLine"),
                        "parent_image": data.get("ParentImage"),
                        "parent_command_line": data.get("ParentCommandLine"),
                        "hashes": data.get("Hashes"),
                        "integrity_level": data.get("IntegrityLevel"),
                        "destination_ip": data.get("DestinationIp"),
                        "destination_port": data.get("DestinationPort"),
                        "protocol": data.get("Protocol"),
                        "query_results": data.get("QueryResults"),
                        "rule_name": data.get("RuleName"),
                    }
                ),
                raw=item,
            )
        ]

    @staticmethod
    def _target(event_id: int, data: dict[str, Any]) -> tuple[str | None, str | None]:
        if event_id == 1:
            return "process", text(data.get("Image"))
        if event_id == 3:
            host, port = text(data.get("DestinationIp")), text(data.get("DestinationPort"))
            return "network_endpoint", (f"{host}:{port}" if host and port else host)
        if event_id in (11, 15, 23):
            return "file", text(data.get("TargetFilename"))
        if event_id in (12, 13, 14):
            return "registry_key", text(data.get("TargetObject"))
        if event_id == 22:
            return "domain", text(data.get("QueryName"))
        if event_id == 7:
            return "image", text(data.get("ImageLoaded"))
        if event_id in (8, 10):
            return "process", text(data.get("TargetImage"))
        return None, None
