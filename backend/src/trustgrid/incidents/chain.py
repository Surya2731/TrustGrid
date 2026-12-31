"""DR-029 as a stored alert (TEL-08). Pure code; `replayed.py` does it for a replay.

The rule itself is `exfil.find_chain`. An incident has at most one such alert: it is worked out
again with the incident, and taken back when late logs show it was wrong and nobody has judged it.
"""

import hashlib
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from trustgrid.db.models import AlertRecord
from trustgrid.detect.engine import EVIDENCE_EVENTS
from trustgrid.incidents.describe import label_of
from trustgrid.incidents.exfil import COMPOSITE, EXFILTRATION, Chain, standing
from trustgrid.incidents.priority import score, total


def _named(surfaces: Sequence[str]) -> str:
    shown = ["SaaS" if s == "saas" else s for s in surfaces]
    return f"{', '.join(shown[:-1])} and {shown[-1]}"


def chain_text(who: str, chain: Chain) -> str:
    n = chain.minutes
    after = "within a minute" if n < 1 else f"{n} minute{'' if n == 1 else 's'} after"
    after = f"{after} of" if n < 1 else after
    return f"{who}: data left {after} the first compromise, over {_named(chain.surfaces)}"[:1000]


def chain_values(alerts: Sequence[AlertRecord], chain: Chain) -> dict[str, Any]:
    """The columns of the alert that follow from the incident's other alerts."""
    counted = sorted(standing(alerts), key=lambda a: (a.first_seen, a.fired_at, a.rule_id))
    thief = min(
        (a for a in counted if a.tactic == EXFILTRATION), key=lambda a: (a.fired_at, a.rule_id)
    )
    who = label_of(thief)
    people = {a.identity_id for a in counted}
    reasons = score(
        COMPOSITE.severity,
        privileged=None,
        known_account=True,  # the alerts it rests on say who
        actions=("exfiltration",),
        count=sum(a.event_count for a in counted),
        surfaces=chain.surfaces,
    )
    return {
        "entity": thief.entity,
        "entity_key": thief.entity_key,
        "identity_id": people.pop() if len(people) == 1 else None,
        "surfaces": sorted(chain.surfaces),
        "sources": sorted({s for a in counted for s in a.sources}),
        "first_seen": chain.first_seen,
        "last_seen": chain.fired_at,
        "fired_at": chain.fired_at,
        "onset_at": chain.first_seen,
        "event_count": sum(a.event_count for a in counted),
        "event_ids": list(dict.fromkeys(a.event_ids[0] for a in counted if a.event_ids))[
            :EVIDENCE_EVENTS
        ],
        "message": chain_text(who, chain),
        "evidence": {
            "who": who,
            "minutes_to_exfiltration": chain.minutes,
            "rules": list(dict.fromkeys(a.rule_id for a in counted)),
        },
        "priority": total(reasons),
        "priority_reasons": [r.stored() for r in reasons],
    }


def chain_row(
    row_id: str, incident_id: str, alerts: Sequence[AlertRecord], chain: Chain, at: datetime
) -> dict[str, Any]:
    counted = standing(alerts)
    return {
        **chain_values(alerts, chain),
        "id": row_id,
        "organization_id": counted[0].organization_id,
        "fingerprint": hashlib.sha256(f"{COMPOSITE.id}\0{incident_id}".encode()).hexdigest(),
        "rule_id": COMPOSITE.id,
        "rule_name": COMPOSITE.name,
        "rule_version": COMPOSITE.version,
        "severity": COMPOSITE.severity,
        "technique": COMPOSITE.technique,
        "tactic": None,
        "correlation_keys": [],  # it joins nothing: the others do
        "detected_at": max(at, *(a.detected_at for a in counted)),
        "occurrences": 1,
        "status": "open",
        "status_reason": None,
        "status_at": None,
        "incident_id": incident_id,
        "synthetic": all(a.synthetic for a in counted),
        "updated_at": at,
    }
