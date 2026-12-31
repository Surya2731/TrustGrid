"""What a step can act on, as a playbook writes it: ${incident.<field>} (RSP-01).

The field says where to look in the incident; the action says what kind of thing is wanted. So
`revoke_oauth_grants` on ${incident.actor} is the grants that account gave, and `rotate_key` on it
is that account's keys. targets.py finds them.
"""

import re

TARGET_FIELDS: dict[str, tuple[str, ...]] = {  # field -> the kinds of target it can give
    "actor": ("account", "grant", "key"),  # the account behind the most urgent alert
    "actors": ("account", "grant", "key"),  # the accounts behind all of them
    "hosts": ("host",),
    "addresses": ("address",),  # where the activity came from
    "destinations": ("address",),  # where a device connected to
    "grants": ("grant",),  # the apps the alerts are about
    "keys": ("key",),  # the keys that were used
}
TARGET_TEXT = re.compile(r"\$\{\s*incident\.([a-z_]+)\s*\}")
