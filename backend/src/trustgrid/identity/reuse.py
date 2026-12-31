"""The same credential in more than one place (IDN-15).

A key that opens production and also a test system is only as safe as the test system. Each
credential may carry a fingerprint, a hash of the secret computed where the secret lives; the
secret itself is never imported (the parser refuses anything that is not a hash). Two active
credentials of one organization with the same fingerprint are the same secret:

  credential.reused_across_environments  held in production and in a non-production environment.
                                         High; critical when a holder is privileged.
  credential.reused_across_systems       held by more than one account or in more than one
                                         system, and not shown to span production and
                                         non-production. Medium; high when a holder is privileged.

Unknown is not an environment: a credential with no environment never makes a group
cross-environment. Credentials with no fingerprint are not compared, and organizations never
compare with each other. Only the start of a fingerprint is ever shown.
"""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

ReuseRule = Literal["credential.reused_across_environments", "credential.reused_across_systems"]
ReuseSeverity = Literal["critical", "high", "medium"]
SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2}
SHOWN = 12  # characters of a fingerprint that are ever shown
_PRODUCTION = frozenset({"prod", "production", "prd", "live"})


def environment_of(value: str | None) -> str | None:
    """A normalised environment: production for its usual names, otherwise the lower-cased word.
    None when there is none."""
    if value is None or not value.strip():
        return None
    word = value.strip().lower()
    return "production" if word in _PRODUCTION else word


@dataclass(frozen=True)
class Held:
    """One credential, with the account that holds it."""

    organization_id: str
    identity_id: str
    name: str
    external_id: str
    source: str
    credential_id: str
    type: str
    fingerprint: str | None
    environment: str | None
    privileged: bool
    active: bool


@dataclass(frozen=True)
class ReuseGroup:
    rule: ReuseRule
    severity: ReuseSeverity
    fingerprint: str  # the start only
    environments: list[str]
    holders: list[Held]
    reason: str
    recommendation: str


def _list(words: list[str]) -> str:
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def find_reuse(credentials: Sequence[Held]) -> list[ReuseGroup]:
    """The reused fingerprints among these credentials, worst first, in a fixed order."""
    groups: dict[tuple[str, str], list[Held]] = defaultdict(list)
    for held in credentials:
        if held.active and held.fingerprint:
            groups[(held.organization_id, held.fingerprint)].append(held)
    found: list[ReuseGroup] = []
    for (_org, fingerprint), members in groups.items():
        holders = sorted(members, key=lambda h: (h.source, h.external_id, h.credential_id))
        if len({(h.identity_id, h.credential_id) for h in holders}) < 2:
            continue
        environments = sorted({e for h in holders if (e := environment_of(h.environment))})
        privileged = any(h.privileged for h in holders)
        accounts = len({h.identity_id for h in holders})
        systems = len({h.source for h in holders})
        if "production" in environments and len(environments) > 1:
            names = ["production", *[e for e in environments if e != "production"]]
            found.append(
                ReuseGroup(
                    "credential.reused_across_environments",
                    "critical" if privileged else "high",
                    fingerprint[:SHOWN],
                    environments,
                    holders,
                    f"The same secret is held in {_list(names)}: whoever reaches the weakest of "
                    "them holds the key to production",
                    "Issue a separate credential for each environment and revoke the shared one",
                )
            )
        else:
            scope = f"{systems} systems" if systems > 1 else f"{accounts} accounts"
            found.append(
                ReuseGroup(
                    "credential.reused_across_systems",
                    "high" if privileged else "medium",
                    fingerprint[:SHOWN],
                    environments,
                    holders,
                    f"The same secret is held by {accounts} accounts in {scope}"
                    if systems > 1
                    else f"The same secret is shared by {scope}",
                    "Give each account and system its own credential, and revoke the shared one",
                )
            )
    found.sort(key=lambda g: (SEVERITY_ORDER[g.severity], g.fingerprint, g.rule))
    return found
