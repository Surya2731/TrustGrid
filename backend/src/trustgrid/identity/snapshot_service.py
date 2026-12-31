"""Compute, store, and invalidate risk score & finding snapshots (PLT-10)."""

import hashlib
import json
from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.job_repository import JobRepository
from trustgrid.db.repositories import IdentityRepository
from trustgrid.db.snapshot_repository import (
    SnapshotRepository,
    StoredIdentityRisk,
    StoredOrganizationRisk,
)
from trustgrid.db.tenancy import scope_session
from trustgrid.identity.risk import merged_weights, summarize_scores
from trustgrid.identity.risk_service import RiskService

RECOMPUTE_JOB_KIND = "recompute_findings"


def config_fingerprint(settings: Settings) -> str:
    """Stable digest of every setting that can change a risk score or finding."""
    payload = {
        "weights": merged_weights(settings.risk_weights),
        "stale_days": settings.stale_days,
        "unused_permission_days": settings.unused_permission_days,
        "timebound_max_days": settings.timebound_max_days,
        "admin_roles": sorted(settings.admin_roles),
        "break_glass_accounts": sorted(settings.break_glass_accounts),
        "generic_names": sorted(settings.generic_names),
        "shared_hosts_threshold": settings.shared_hosts_threshold,
        "shared_hosts_window_hours": settings.shared_hosts_window_hours,
        "shared_lookback_days": settings.shared_lookback_days,
        "key_max_age_days": settings.key_max_age_days,
        "key_max_age_standard_days": settings.key_max_age_standard_days,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def recompute_organization_risk(
    session: Session,
    settings: Settings,
    organization_id: str,
    now: datetime | None = None,
) -> StoredOrganizationRisk:
    """Calculate every identity's risk score and findings and store the snapshot.

    Uses ``RiskService.assess(..., bulk=True)`` directly so stored findings and scores are
    guaranteed to match a fresh calculation. The caller commits.
    """
    moment = now or datetime.now(UTC)
    scope_session(session, organization_id)
    identities, _total = IdentityRepository(session).search(limit=None)
    judged = RiskService(session, settings).assess(identities, moment, bulk=True)
    digest = config_fingerprint(settings)

    identity_rows: list[StoredIdentityRisk] = []
    by_category: Counter[str] = Counter()
    for assessment in judged.values():
        score = assessment.score
        top = score.contributions[0] if score.contributions else None
        by_category.update(c.category for c in score.contributions)
        identity_rows.append(
            StoredIdentityRisk(
                identity_id=assessment.identity.id,
                organization_id=organization_id,
                score=score.score,
                level=score.level,
                top_category=top.category if top else None,
                top_reason=top.reason if top else None,
                contributions=[asdict(c) for c in score.contributions],
                no_data=list(assessment.no_data),
                weights_hash=digest,
                computed_at=moment,
                stale=False,
            )
        )

    organization = summarize_scores(a.score.score for a in judged.values())
    summary = StoredOrganizationRisk(
        organization_id=organization_id,
        identities=organization.identities,
        score=organization.score,
        by_level=organization.by_level,
        at_risk=organization.at_risk,
        at_risk_percent=organization.at_risk_percent,
        by_category=dict(by_category),
        weights_hash=digest,
        computed_at=moment,
        stale=False,
    )
    SnapshotRepository(session).replace_organization_snapshots(
        organization_id, identity_rows, summary
    )
    return summary


def invalidate_organization_risk(
    session: Session,
    organization_id: str | None,
    *,
    enqueue_job: bool = True,
    now: datetime | None = None,
) -> int:
    """Mark stored snapshots stale and enqueue background recomputation for affected orgs.

    Only enqueues a ``recompute_findings`` job when an organization already has a stored snapshot
    and does not already have a queued recomputation waiting, so repeated rapid imports coalesce.
    The caller commits.
    """
    repo = SnapshotRepository(session)
    affected = repo.mark_stale(organization_id)
    if not enqueue_job or affected == 0:
        return affected

    orgs = [organization_id] if organization_id is not None else repo.snapshot_organizations()
    jobs = JobRepository(session)
    for org in orgs:
        if not jobs.has_queued(RECOMPUTE_JOB_KIND, organization_id=org):
            jobs.enqueue(RECOMPUTE_JOB_KIND, {}, organization_id=org, now=now)
    return affected
