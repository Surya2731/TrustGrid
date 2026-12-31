"""Hypervisor: VMware vCenter events as JSON (TEL-01). Fields follow the vSphere Event object
(createdTime, userName, eventTypeId, fullFormattedMessage, and the vm, host, ds and computeResource
entities it names)."""

from typing import Any

from trustgrid.ingest.logs.base import (
    JsonLogParser,
    Outcome,
    ParsedRecord,
    clean,
    dig,
    ip,
    required,
    stamp,
    text,
)
from trustgrid.schemas.event import SourceType

# The most specific thing the event names comes first: a datastore event also names its host.
_ENTITIES = (("vm", "vm"), ("ds", "datastore"), ("host", "host"), ("computeResource", "cluster"))
_FAILURE_WORDS = ("fail", "badusername", "denied", "nopermission", "invalid")
_SUCCESS_SUFFIXES = ("usersessionevent", "userloginsessionevent")


class VCenterParser(JsonLogParser):
    name = "vcenter"
    source_type = SourceType.HYPERVISOR
    description = "VMware vCenter events (a JSON list or one event per line)"

    def extract(self, item: dict[str, Any], line: int) -> list[ParsedRecord]:
        action = required(text(item.get("eventTypeId") or item.get("type")), "eventTypeId")
        lowered = action.lower()
        outcome: Outcome | None = None
        if any(word in lowered for word in _FAILURE_WORDS):
            outcome = "failure"
        elif lowered.endswith("userloginsessionevent"):
            outcome = "success"
        target_type: str | None = None
        target_id: str | None = None
        for key, kind in _ENTITIES:
            name = text(dig(item, f"{key}.name"))
            if name:
                target_type, target_id = kind, name
                break
        user = text(item.get("userName"))
        return [
            ParsedRecord(
                line=line,
                source_type=self.source_type.value,
                timestamp=required(stamp(item.get("createdTime")), "createdTime"),
                action=action,
                actor_id=user,
                actor_name=user,
                target_type=target_type,
                target_id=target_id,
                outcome=outcome,
                src_ip=ip(item.get("ipAddress")),
                device_id=text(dig(item, "host.name")),
                attributes=clean(
                    {
                        "event_id": item.get("key"),
                        "chain_id": item.get("chainId"),
                        "message": item.get("fullFormattedMessage"),
                        "host": dig(item, "host.name"),
                        "datacenter": dig(item, "datacenter.name"),
                    }
                ),
                raw=item,
            )
        ]
