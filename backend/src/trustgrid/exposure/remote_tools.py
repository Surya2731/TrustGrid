"""Remote-access tools seen on hosts, approved or not (TRM-11). Pure code.

A tool is known from what was installed (the product's name) or from what ran (the file name of the
program). A file name is a hint and not proof: a renamed program is missed, and another program can
have the same name. The answer says so when there is nothing better.
"""

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from trustgrid.detect.lists import Listed, ListEntry, is_listed
from trustgrid.exposure.remote_catalog import Tool

LIST = "approved_remote_tools"
_SHOWN = 20  # accounts of one tool on one host
_BY_NAME_ONLY = (
    "Recognised by its file name only, so another program could have this name and a renamed one "
    "would be missed"
)


@dataclass(frozen=True)
class Use:
    """One event about a tool."""

    organization_id: str
    host: str
    tool: Tool
    at: datetime
    account: str
    installed: bool


@dataclass(frozen=True)
class ToolOnHost:
    key: str
    tool: str
    vendor: str
    host: str
    organization_id: str
    status: Literal["approved", "unapproved"]
    reason: str
    accounts: tuple[str, ...]
    installed_at: datetime | None
    first_seen: datetime
    last_seen: datetime
    events: int


def _why_not(use: Use, entries: Sequence[Listed]) -> str | None:
    """Why this use was not approved, or None when it was."""
    key, host, at = use.tool.key, use.host, use.at
    if is_listed(entries, key, scope=host, at=at):
        return None
    if not is_listed([ListEntry(e.value) for e in entries], key, scope=host, at=at):
        return "It is not on the list of approved remote tools"
    if is_listed([ListEntry(e.value, e.scope) for e in entries], key, scope=host, at=at):
        return "It was used outside the time it is approved for"
    return "It is approved for other devices, but not for this one"


def tools_on_hosts(
    uses: Iterable[Use], approved: Mapping[str, Sequence[Listed]]
) -> list[ToolOnHost]:
    """One entry for each tool on each host, the ones nobody approved first. `approved` holds the
    list of each organization: an approval in one says nothing about another. One use that was not
    approved is enough, so an approval that starts today does not clear last week."""
    groups: dict[tuple[str, str, str], list[Use]] = defaultdict(list)
    for use in uses:
        groups[(use.organization_id, use.host.strip().casefold(), use.tool.key)].append(use)
    found: list[ToolOnHost] = []
    for (organization, _, key), some in groups.items():
        some.sort(key=lambda u: u.at)
        entries = approved.get(organization, ())
        refused = next((why for u in reversed(some) if (why := _why_not(u, entries))), None)
        everywhere = is_listed(entries, key, scope=None, at=some[-1].at)
        reason = refused or f"Approved for {'every device' if everywhere else 'this device'}"
        installs = [u.at for u in some if u.installed]
        if not installs:
            reason = f"{reason}. {_BY_NAME_ONLY}"
        newest = some[-1]
        found.append(
            ToolOnHost(
                key=key,
                tool=newest.tool.name,
                vendor=newest.tool.vendor,
                host=newest.host,
                organization_id=organization,
                status="unapproved" if refused else "approved",
                reason=reason,
                accounts=tuple(sorted({u.account for u in some}, key=str.casefold)[:_SHOWN]),
                installed_at=max(installs, default=None),
                first_seen=some[0].at,
                last_seen=newest.at,
                events=len(some),
            )
        )
    return sorted(
        found,
        key=lambda t: (
            t.status == "approved", -t.last_seen.timestamp(), t.host.casefold(), t.key,
            t.organization_id,
        ),
    )  # fmt: skip
