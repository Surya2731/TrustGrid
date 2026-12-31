"""IDN-11: collect the findings of the identity checks and score them.

The judgement itself stays in the check modules (hygiene, permissions, standing_admin,
credentials, mfa, shared); this module only asks them, so the score can never disagree with the
check lists. Nothing is stored: like the checks, a score is worked out when it is asked for, so a
changed setting or a new import shows at once.

Two ways to read the data, one judgement:

* `bulk=False` reads the rows of these identities only (for a page of a list or one report);
* `bulk=True` reads every row (for a ranking or the organization summary).

Either way each table is read with one statement, not with one for each identity.
"""

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import groupby
from operator import attrgetter
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.repositories import (
    CredentialRepository,
    GrantRepository,
    MfaRepository,
    RoleRepository,
)
from trustgrid.identity.credentials import analyze_credentials
from trustgrid.identity.hygiene import evaluate
from trustgrid.identity.mfa import analyze_mfa
from trustgrid.identity.orphan_service import analyses_for
from trustgrid.identity.permissions import findings_from_counts
from trustgrid.identity.privilege import bases_from
from trustgrid.identity.risk import Factor, RiskScore, Severity, score_factors
from trustgrid.identity.shared_service import analyze_few, scan_shared
from trustgrid.identity.standing_admin import analyze_roles, is_break_glass
from trustgrid.schemas.identity import Identity
from trustgrid.schemas.mfa import MFA_EXEMPT_CLASSES

# A longer list is read like the whole estate: naming each identity in a statement costs more, and
# a database limits how many can be named.
_FEW = 200


@dataclass(frozen=True, slots=True)
class Assessment:
    identity: Identity
    score: RiskScore
    no_data: list[str]  # checks that had nothing to judge this identity on: unknown, not good


def _severity(value: str) -> Severity:
    """The checks use a few more words than the score does; "critical" is worth the same as
    "high" (a high finding is already the full weight of its check)."""
    return "high" if value == "critical" else value  # type: ignore[return-value]


def _group(rows: Iterable[Any], wanted: set[str]) -> dict[str, list[Any]]:
    """The rows come with those of one identity together."""
    return {
        identity_id: list(own)
        for identity_id, own in groupby(rows, key=attrgetter("identity_id"))
        if identity_id in wanted
    }


class RiskService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._session = session
        self._settings = settings

    def assess(
        self, identities: Sequence[Identity], now: datetime, *, bulk: bool
    ) -> dict[str, Assessment]:
        """The score of each identity, by id."""
        settings = self._settings
        wanted = {i.id for i in identities}
        bulk = bulk or len(wanted) > _FEW
        only = None if bulk else wanted
        cutoff = now - timedelta(days=settings.unused_permission_days)
        grant_counts, grant_wildcards = GrantRepository(self._session).risk_summaries(cutoff, only)
        roles = _group(RoleRepository(self._session).all_with_identity(only), wanted)
        credentials = _group(CredentialRepository(self._session).all_with_identity(only), wanted)
        mfa = _group(MfaRepository(self._session).all_with_identity(only), wanted)
        bases = bases_from(
            settings,
            {i.id: i for i in identities},
            now,
            roles=((r.identity_id, r.role, r.expires_at) for rows in roles.values() for r in rows),
            permissions=(
                (identity_id, perm)
                for identity_id, perms in grant_wildcards.items()
                if identity_id in wanted
                for perm in perms
            ),
        )
        shared = self._shared(identities, now, bulk, bases)
        orphans = analyses_for(self._session, settings, identities, now, bases)
        break_glass = frozenset(settings.break_glass_accounts)
        role_options: dict[str, Any] = {
            "timebound_max_days": settings.timebound_max_days,
            "admin_roles": frozenset(settings.admin_roles),
            "idle_days": settings.unused_permission_days,
        }

        found: dict[str, Assessment] = {}
        for identity in identities:
            basis = bases[identity.id]
            cls = identity.identity_class.value if identity.identity_class else None
            factors: list[Factor] = []
            no_data: list[str] = []

            hygiene = evaluate(identity, now, settings.stale_days)
            if hygiene.flagged:
                factors.append(
                    Factor(
                        "stale",
                        "stale.unused",
                        _severity(hygiene.severity or "low"),
                        hygiene.reason,
                    )
                )

            counts = grant_counts.get(identity.id)
            if counts is not None:
                used, unused, new, unbounded = counts
                findings = findings_from_counts(
                    used=used,
                    unused=unused,
                    new=new,
                    unbounded=unbounded,
                    wildcard_permissions=grant_wildcards.get(identity.id, ()),
                    window_days=settings.unused_permission_days,
                )
                factors += [
                    Factor("permissions", f.rule, _severity(f.severity), f.reason) for f in findings
                ]
            else:
                no_data.append("permissions")

            if roles.get(identity.id):
                role_analysis = analyze_roles(
                    roles[identity.id],
                    now,
                    enabled=identity.enabled,
                    break_glass=is_break_glass(identity, break_glass),
                    **role_options,
                )
                factors += [
                    Factor("roles", "roles.standing_admin", _severity(f.severity), f.reason)
                    for f in role_analysis.findings
                ]
            else:
                no_data.append("roles")

            if credentials.get(identity.id):
                credential_analysis = analyze_credentials(
                    credentials[identity.id],
                    now,
                    privileged_basis=basis,
                    privileged_limit_days=settings.key_max_age_days,
                    standard_limit_days=settings.key_max_age_standard_days,
                    enabled=identity.enabled,
                )
                factors += [
                    Factor("credentials", "credentials.overdue", _severity(f.severity), f.reason)
                    for f in credential_analysis.findings
                ]
            else:
                no_data.append("credentials")

            if cls not in MFA_EXEMPT_CLASSES:  # not applicable is not the same as unknown
                if mfa.get(identity.id):
                    finding = analyze_mfa(
                        mfa[identity.id], privileged_basis=basis, enabled=identity.enabled
                    ).finding
                    if finding is not None:
                        factors.append(
                            Factor("mfa", finding.rule, _severity(finding.severity), finding.reason)
                        )
                else:
                    no_data.append("mfa")

            factors += [
                Factor("shared", f.rule, _severity(f.severity), f.reason)
                for f in shared.get(identity.id, [])
            ]
            orphan = orphans[identity.id]
            if orphan.applicable:  # a machine is not a person: not applicable is not unknown
                if orphan.roster_loaded:
                    factors += [
                        Factor("orphaned", f.rule, _severity(f.severity), f.reason)
                        for f in orphan.findings
                    ]
                else:
                    no_data.append("orphaned")
            found[identity.id] = Assessment(
                identity, score_factors(factors, settings.risk_weights), no_data
            )
        return found

    def _shared(
        self,
        identities: Sequence[Identity],
        now: datetime,
        bulk: bool,
        bases: Mapping[str, str | None],
    ) -> dict[str, list[Any]]:
        if not bulk:
            few = analyze_few(self._session, self._settings, identities, now, bases)
            return {identity_id: one.analysis.findings for identity_id, one in few.items()}
        found: dict[str, list[Any]] = defaultdict(list)
        for row in scan_shared(self._session, self._settings, now, counts=False, bases=bases).rows:
            found[row.identity_id].append(row.finding)
        return found
