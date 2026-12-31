"""Which settings can be changed in the app, and how far (UI-12).

Everything else stays in the environment: secrets, what may reach the network, and how far playbooks
may go on their own. The smallest and largest value are those of core/config.py, so the app never
accepts what the environment would refuse; `most` adds a sensible maximum where config.py has none.
"""

from dataclasses import dataclass
from typing import Literal

from trustgrid.core.config import Settings

Group = Literal["identity", "keys", "integrations", "detection", "response"]
Kind = Literal["number", "names", "yes_no"]
MAX_NAMES = 500  # in one list


@dataclass(frozen=True)
class Known:
    key: str
    group: Group
    label: str
    description: str
    unit: str | None = None
    most: int | None = None  # only for a number
    only_added: bool = False  # names from the environment cannot be taken off here

    @property
    def kind(self) -> Kind:
        if self.most is not None:
            return "number"
        return "yes_no" if Settings.model_fields[self.key].annotation is bool else "names"

    @property
    def is_number(self) -> bool:
        return self.kind == "number"

    @property
    def minimum(self) -> int:
        return max([*_limits(self.key, "ge"), *(n + 1 for n in _limits(self.key, "gt")), 0])

    @property
    def maximum(self) -> int:
        return min([*_limits(self.key, "le"), self.most or 0])


def _limits(key: str, name: str) -> list[int]:
    """What core/config.py says about this setting, e.g. ge=1."""
    found = (getattr(rule, name, None) for rule in Settings.model_fields[key].metadata)
    return [int(limit) for limit in found if limit is not None]


CATALOG: dict[str, Known] = {
    known.key: known
    for known in (
        Known(
            "stale_days", "identity", "Stale account",
            "An account that nobody has used for this long is shown as stale.",
            "days", 3650,
        ),
        Known(
            "unused_permission_days", "identity", "Unused permission",
            "A permission that was not used for this long is reported as not needed.",
            "days", 3650,
        ),
        Known(
            "timebound_max_days", "identity", "Longest temporary admin access",
            "Admin access that ends later than this counts as standing access.",
            "days", 365,
        ),
        Known(
            "shared_hosts_threshold", "identity", "Shared account: devices",
            "An account used on this many devices within the period below may be shared.",
            "devices", 1000,
        ),
        Known(
            "shared_hosts_window_hours", "identity", "Shared account: period",
            "How close together the uses on different devices must be.",
            "hours", 720,
        ),
        Known(
            "admin_roles", "identity", "Extra administrator roles",
            "Roles of your own that give administrator rights, on top of the well-known ones.",
        ),
        Known(
            "generic_names", "identity", "Extra generic account names",
            "Names that belong to no one person, such as frontdesk, on top of the well-known ones.",
        ),
        Known(
            "key_max_age_days", "keys", "Oldest key with administrator rights",
            "A key of a privileged account must be replaced after this long.",
            "days", 3650,
        ),
        Known(
            "key_max_age_standard_days", "keys", "Oldest other key",
            "A key of any other account must be replaced after this long.",
            "days", 3650,
        ),
        Known(
            "dormant_integration_days", "integrations", "Dormant integration",
            "A connected app that did nothing for this long is reported as not needed.",
            "days", 3650,
        ),
        Known(
            "alert_merge_minutes", "detection", "Merge repeated alerts",
            "The same rule about the same account within this time is one alert. 0: only what "
            "happens at the same moment.",
            "minutes", 1440,
        ),
        Known(
            "incident_window_minutes", "detection", "Join alerts into an incident",
            "Alerts about the same person, device or address within this time are one incident.",
            "minutes", 10080,
        ),
        Known(
            "max_affected", "response", "Most targets of an automatic run",
            "A playbook that would touch more than this does not start on its own.",
            "targets", 1000,
        ),
        Known(
            "max_actions_per_hour", "response", "Most automatic actions",
            "Per organization. After this many, a person must approve.",
            "actions an hour", 10_000,
        ),
        Known(
            "second_person", "response", "A second person must approve",
            "Nobody can approve a playbook run they asked for themselves.",
        ),
        Known(
            "protected_accounts", "response", "Protected accounts",
            "No playbook ever touches these, approved or not. Names set in the environment can be "
            "added to here, and not taken off.",
            only_added=True,
        ),
        Known(
            "break_glass_accounts", "response", "Emergency accounts",
            "Break-glass accounts: no playbook ever touches them, and their use is watched. Names "
            "set in the environment can be added to here, and not taken off.",
            only_added=True,
        ),
    )
}  # fmt: skip
