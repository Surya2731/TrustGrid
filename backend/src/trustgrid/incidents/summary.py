"""The facts of an incident, worked out from its alerts (TEL-04). Pure code, used by detection, by
cases a person opens and by a purge, so an incident always agrees with the alerts it holds."""

from collections.abc import Sequence
from typing import Any, Protocol

from trustgrid.incidents.correlate import incident_severity
from trustgrid.incidents.describe import AlertFacts, entities, title
from trustgrid.incidents.exfil import Finding, labels_of, speed_of
from trustgrid.incidents.priority import incident_priority


class IncidentAlert(AlertFacts, Finding, Protocol):
    @property
    def priority_reasons(self) -> list[dict[str, Any]]: ...
    @property
    def synthetic(self) -> bool: ...


def facts_of(alerts: Sequence[IncidentAlert]) -> dict[str, Any]:
    kept = [a for a in alerts if a.status != "dismissed"]
    shown = kept or alerts
    surfaces = sorted({s for a in kept for s in a.surfaces})
    severity, base = incident_severity((a.severity for a in kept), surfaces)
    speed = speed_of(alerts)
    return {
        "title": title(shown),
        "severity": severity,
        "base_severity": base,
        "priority": incident_priority(severity, [a.priority_reasons for a in kept], surfaces),
        "entities": entities(shown),
        "surfaces": surfaces,
        "labels": labels_of(alerts),
        "compromised_at": speed.compromised_at,
        "exfiltrated_at": speed.exfiltrated_at,
        "first_seen": min(a.first_seen for a in alerts),
        "last_seen": max(a.last_seen for a in alerts),
        "detected_at": min(a.fired_at for a in alerts),
        "synthetic": all(a.synthetic for a in alerts),
    }
