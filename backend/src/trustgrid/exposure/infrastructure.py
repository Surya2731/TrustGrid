"""Hypervisors, VPNs and edge devices: who answers for them, and would we see an attack on them?
(TRM-12) Pure code.

`known_exploited` is what the imported file says; nothing is looked up. How the assets are ranked
against each other, and what a control is worth, is RSP-07: here a control is only mentioned.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

from trustgrid.exposure.words import says_nothing

KINDS = ("hypervisor", "vpn", "firewall", "edge", "management", "other")
CONTROLS = ("waf", "virtual_patch", "ip_allowlist", "segmentation", "mfa", "ips")
SILENT_AFTER = timedelta(days=2)  # these devices log all day, a weekend included
Severity = Literal["info", "low", "medium", "high", "critical"]
Code = Literal["no_owner", "no_logs", "logs_stopped", "internet_facing", "known_exploited"]
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
_NEVER_PUBLIC = ("hypervisor", "management")  # whoever gets in there has everything behind it
_CONTROL_WORDS = {
    "waf": "a web application firewall",
    "virtual_patch": "a virtual patch",
    "ip_allowlist": "a list of allowed addresses",
    "segmentation": "a separate network",
    "mfa": "MFA",
    "ips": "intrusion prevention",
}


@dataclass(frozen=True)
class Asset:
    name: str
    kind: str
    owner: str | None
    internet_facing: bool
    log_source_id: str | None
    last_event_at: datetime | None  # of this device, or of its source when it names no devices
    source_last_event_at: datetime | None
    known_exploited: tuple[str, ...]
    controls: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    code: Code
    severity: Severity
    text: str


def _ago(moment: datetime, now: datetime) -> str:
    days = max(0, (now - moment).days)
    return "1 day" if days == 1 else f"{days:,} days"


def findings_of(asset: Asset, now: datetime) -> list[Finding]:
    """What is wrong with one asset, worst first."""
    found: list[Finding] = []
    if asset.known_exploited:
        ids = ", ".join(asset.known_exploited[:5])
        more = len(asset.known_exploited) - 5
        text = f"The imported file says {ids}{f' and {more} more' if more > 0 else ''} "
        text += "is used in attacks" if len(asset.known_exploited) == 1 else "are used in attacks"
        text += ", and this device can be reached from the internet" * asset.internet_facing
        if asset.controls:
            words = [_CONTROL_WORDS.get(c, c) for c in asset.controls]
            text += f". On record against it: {', '.join(words)}"
        found.append(
            Finding("known_exploited", "critical" if asset.internet_facing else "high", text)
        )
    if says_nothing(asset.owner or ""):
        found.append(
            Finding("no_owner", "medium", "Nobody is on record as responsible for this device")
        )
    if says_nothing(asset.log_source_id or ""):
        found.append(
            Finding(
                "no_logs",
                "high" if asset.internet_facing or asset.kind == "hypervisor" else "medium",
                "No log source is linked, so an attack on this device would not be seen",
            )
        )
    elif asset.last_event_at is None:
        text = f"Linked to the log source {asset.log_source_id}, but nothing has ever arrived"
        if asset.source_last_event_at is not None:
            text += " from this device, only from other devices"
        found.append(Finding("logs_stopped", "high", text))
    elif now - asset.last_event_at > SILENT_AFTER:
        text = f"Its last log arrived {_ago(asset.last_event_at, now)} ago"
        if (
            asset.source_last_event_at is not None
            and now - asset.source_last_event_at <= SILENT_AFTER
        ):
            text += f", while other devices still send through {asset.log_source_id}"
        found.append(Finding("logs_stopped", "high", text))
    if asset.internet_facing:
        exposed = asset.kind in _NEVER_PUBLIC
        found.append(
            Finding(
                "internet_facing",
                "high" if exposed else "info",
                "It can be reached from the internet, which a management system never should be"
                if exposed
                else "It can be reached from the internet, as this kind of device usually is",
            )
        )
    return sorted(found, key=lambda f: SEVERITIES.index(f.severity))
