"""A plan to cut a vendor off: who does what, in which order (TRM-10).

Four phases, for all of the vendor's integrations together: suspend the tokens (stops the access
at once), disable the connectors (nobody can connect them again), rotate the secrets they could
have seen, and verify. Within a phase, an integration that can create others goes before what it
creates, or it could make a new one while the plan is being carried out.

Every step names somebody. When the owner is missing or has left, that is the person who granted
the access if they are still here, or else the role that runs the system, and the note says why.

It is only a plan. Nothing here changes anything, in TRUSTGRID or anywhere else.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Literal

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.organization_repository import OrganizationRepository
from trustgrid.identity.orphan_service import Roster, load_roster
from trustgrid.identity.orphans import _days, _when
from trustgrid.trustmap.affected import (
    not_found,
    owner_state,
    person_state,
    same_vendor,
    vendor_key,
)
from trustgrid.trustmap.blast import BlastItem, blast_radius
from trustgrid.trustmap.scopes import describe, is_org_wide
from trustgrid.trustmap.service import Judged, judge_all

Phase = Literal["suspend", "disable", "rotate", "verify"]
PHASES: tuple[tuple[Phase, str], ...] = (
    ("suspend", "Suspend tokens"),
    ("disable", "Disable connectors"),
    ("rotate", "Rotate secrets"),
    ("verify", "Verify"),
)
NOTE = (
    "This is a plan. TRUSTGRID changes nothing: each step is carried out by the person named, in "
    "the system named."
)
SECURITY = "Security team"
_KINDS = {
    "oauth_app": "app",
    "api_key": "API key",
    "service_principal": "service account",
    "connector": "connector",
    "webhook": "webhook",
}
_SOURCES = {
    "google_workspace": "Google Workspace",
    "entra": "Microsoft Entra",
    "slack": "Slack",
    "github": "GitHub",
    "okta": "Okta",
    "aws": "AWS",
}
_READS = "Nothing stops: this only reads."
_SECRETS = ("code", "cloud", "full_access")  # where keys and passwords are usually found


@dataclass(frozen=True)
class Step:
    order: int  # 0 until the whole plan is put together
    phase: Phase
    action: str
    target: str
    integration_id: str | None
    organization_id: str
    owner: str
    owner_note: str | None
    impact: str


@dataclass(frozen=True)
class Plan:
    vendor: str
    generated_at: datetime
    integrations: int
    note: str
    steps: list[Step] = field(default_factory=list)
    organizations: dict[str, str] = field(default_factory=dict)  # id: name, of those in the plan


def _system(source: str) -> str:
    return _SOURCES.get(source, source)


def _owner(j: Judged, roster: Roster, now: datetime) -> tuple[str, str | None]:
    """Who carries out the steps, and why it is not the owner when it is not."""
    row = j.row
    state = owner_state(j, roster, now)
    if state not in ("none", "departed"):
        return row.owner.strip(), None
    why = "No owner is recorded" if state == "none" else f"The owner, {row.owner.strip()}, has left"
    granter = (row.granted_by or "").strip()
    if granter and granter.casefold() != (row.owner or "").strip().casefold():
        if person_state(granter, row.organization_id, roster, now) != "departed":
            return granter, f"{why}. This is who granted the access"
        why += f", and so has {granter}, who granted the access"
    return f"Administrator of {_system(row.source)}", f"{why}. Name a person before you start"


def _creators_first(rows: Sequence[Judged], everything: Sequence[Judged]) -> dict[str, int]:
    """How many of the others each integration can create, directly or through one another. If A
    can create B, A can create all that B can and B itself, so it has the higher number. Two that
    can create each other count as equal."""
    items = {
        j.row.id: BlastItem(
            id=j.row.id,
            source=j.row.source,
            external_id=j.row.external_id,
            vendor=j.row.vendor,
            name=j.row.name,
            scopes=(),
            # switched off, it can create nothing any more
            can_create=tuple(j.row.can_create or ()) if j.row.enabled else (),
        )
        for j in everything
    }
    values = list(items.values())
    reach = {
        i.id: {r.id for r in blast_radius(values, integration_id=i.id).integrations} - {i.id}
        for i in values
        if i.can_create
    }
    return {
        j.row.id: sum(
            1 for other in reach.get(j.row.id, ()) if j.row.id not in reach.get(other, ())
        )
        for j in rows
    }


def _made_by(rows: Sequence[Judged], everything: Sequence[Judged]) -> list[tuple[Judged, str]]:
    """Integrations of other vendors that this vendor's can create, and through which."""
    vendors_own = {j.row.id for j in rows}
    by_id = {j.row.id: j for j in everything}
    items = [
        BlastItem(
            id=j.row.id, source=j.row.source, external_id=j.row.external_id,
            vendor=vendor_key(j.row.vendor),
            name=j.row.name, scopes=(), can_create=tuple(j.row.can_create or ()),
        )
        for j in everything
        if j.row.enabled
    ]  # fmt: skip
    reached = blast_radius(items, vendor=vendor_key(rows[0].row.vendor)).integrations
    return [(by_id[r.id], r.via) for r in reached if r.via is not None and r.id not in vendors_own]


def _access(j: Judged) -> str:
    """What it could do, in words, and what we do not know about that."""
    known = list(dict.fromkeys(describe(s).lower() for s in j.scopes if s.access is not None))
    text = "; ".join(known[:4]) + (f"; and {len(known) - 4} more" if len(known) > 4 else "")
    unknown = sum(1 for s in j.scopes if s.access is None)
    if not j.scopes:
        return "what it can reach is not recorded"
    if unknown:
        more = f"{unknown} scope{'s' if unknown != 1 else ''} we do not recognise"
        text = f"{text}; and {more}" if text else more
    return text


def _use(j: Judged, now: datetime) -> str:
    if j.row.last_used is not None:
        return f"Last used {_when(_days(now, j.row.last_used))}."
    if j.row.usage_known:
        return "It was never used."
    return "Its last use is not reported, so ask before you start."


def _people(j: Judged) -> str:
    users = {u.casefold() for u in j.row.users or []}
    wide = any(is_org_wide(s) for s in j.scopes)
    if users:
        text = f"{len(users):,} {'person' if len(users) == 1 else 'people'} authorised it"
    else:
        text = "Who uses it is not recorded"
    return text + (", and it reaches everyone's data." if wide else ".")


def _words(j: Judged, phase: Phase, now: datetime) -> tuple[str, str]:
    """(what to do, what stops working)."""
    row = j.row
    kind, system = _KINDS.get(row.kind, "integration"), _system(row.source)
    if phase == "suspend":
        what = (
            f"Revoke the key in {system}"
            if row.kind == "api_key"
            else f"Revoke every token of this {kind} in {system} and end its sessions"
        )
        if not row.enabled:
            return f"{what}. It is switched off, but old tokens may still work", (
                f"Nothing in use should stop: it is already switched off. {_use(j, now)}"
            )
        return what, f"{row.name} stops at once: {_access(j)}. {_people(j)} {_use(j, now)}"
    if phase == "disable":
        return (
            f"Switch this {kind} off in {system} and block anybody from approving it again",
            f"Nobody can connect {row.name} again until it is switched back on.",
        )
    if phase == "rotate":
        what = f"Replace the {kind if row.kind == 'api_key' else 'secrets'} {row.name} was given"
        if any(s.category in _SECRETS for s in j.scopes):
            what += ", and any password or key kept where it could read"
        return what, "Whatever else uses the same secrets stops until it has the new ones."
    return (
        f"Check in the logs of {system} that {row.name} did nothing after its tokens were "
        "revoked, and look at what it did in the 90 days before",
        _READS,
    )


def _steps_for(
    rows: Sequence[Judged], everything: Sequence[Judged], roster: Roster, now: datetime
) -> list[Step]:
    """The steps of one organization, phase by phase, still without their numbers."""
    organization = rows[0].row.organization_id
    rank = _creators_first(rows, everything)
    ordered = sorted(
        rows, key=lambda j: (-rank[j.row.id], not j.row.enabled, j.row.name.casefold(), j.row.id)
    )
    steps: list[Step] = []
    for phase, _ in PHASES:
        for j in ordered:
            if phase == "disable" and not j.row.enabled:
                continue  # it already is
            owner, note = _owner(j, roster, now)
            action, impact = _words(j, phase, now)
            steps.append(
                Step(0, phase, action, j.row.name, j.row.id, organization, owner, note, impact)
            )
    for made, via in _made_by(rows, everything):
        owner, note = _owner(made, roster, now)
        steps.append(
            Step(
                0,
                "verify",
                f"Check whether {via} created or changed {made.row.name} "
                f"({made.row.vendor.strip()}), which it is able to do. If you cannot tell, revoke "
                "that one too",
                made.row.name,
                made.row.id,
                organization,
                owner,
                note,
                _READS,
            )
        )
    vendor = ordered[0].row.vendor.strip()
    systems = sorted({_system(j.row.source) for j in rows})
    steps.append(
        Step(
            0,
            "verify",
            f"Look in {', '.join(systems)} for any app, key or account of {vendor} that is not "
            "in this plan, and import the list of integrations again to confirm they are off",
            vendor,
            None,
            organization,
            SECURITY,
            "It covers all of the vendor's integrations",
            _READS,
        )
    )
    return steps


def revocation_plan(session: Session, settings: Settings, vendor: str, now: datetime) -> Plan:
    judged, _ = judge_all(session, settings, now)
    asked = vendor.strip()
    matches = same_vendor(judged, asked)
    if not matches:
        return Plan(asked, now, 0, f"There is nothing to plan. {not_found(asked, judged)[1]}")
    roster = load_roster(session)
    names = {o.id: o.name for o, _ in OrganizationRepository(session).list_with_counts()}
    ids = sorted({j.row.organization_id for j in matches}, key=lambda i: (names.get(i, i), i))
    drafts = [
        step
        for organization in ids
        for step in _steps_for(
            [j for j in matches if j.row.organization_id == organization],
            [j for j in judged if j.row.organization_id == organization],
            roster,
            now,
        )
    ]
    phases = [phase for phase, _ in PHASES]
    drafts.sort(key=lambda step: phases.index(step.phase))  # keeps the order within a phase
    steps = [replace(step, order=number) for number, step in enumerate(drafts, 1)]
    return Plan(
        vendor=matches[0].row.vendor.strip(),
        generated_at=now,
        integrations=len(matches),
        note=NOTE,
        steps=steps,
        organizations={i: names.get(i, i) for i in ids},
    )


# The runbook ------------------------------------------------------------------------------------
_MARKDOWN = re.compile(r"([\\`*_{}\[\]()#+!|~])")


def safe_markdown(text: str) -> str:
    """Text from the inventory as plain text in Markdown: it cannot make a heading, a link, a
    picture or HTML, whatever an app or a vendor calls itself."""
    line = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    line = _MARKDOWN.sub(r"\\\1", line)
    line = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    # some viewers turn a bare address into a link
    return re.sub(r"(?i)(?<=www)\.|:(?=//)", lambda m: "\\" + m[0], line)


def plan_markdown(plan: Plan) -> str:
    s = safe_markdown
    lines = [
        f"# Revocation plan: {s(plan.vendor)}",
        "",
        f"Made {plan.generated_at:%Y-%m-%d %H:%M} UTC. "
        f"Integrations: {plan.integrations}. Steps: {len(plan.steps)}.",
        "",
        s(plan.note),
        "",
    ]
    several = len(plan.organizations) > 1
    if len(plan.organizations) == 1:
        lines += [f"Organization: {s(next(iter(plan.organizations.values())))}", ""]
    for number, (phase, title) in enumerate(PHASES, 1):
        steps = [step for step in plan.steps if step.phase == phase]
        if not steps:
            continue
        lines += [f"## {number}. {title}", ""]
        for step in steps:
            where = f" ({s(plan.organizations[step.organization_id])})" if several else ""
            note = f" ({s(step.owner_note)})" if step.owner_note else ""
            lines += [
                f"- [ ] **Step {step.order}: {s(step.target)}**{where}",
                f"  - Do: {s(step.action)}",
                f"  - Who: {s(step.owner)}{note}",
                f"  - What stops: {s(step.impact)}",
            ]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def plan_filename(plan: Plan) -> str:
    """Letters, digits and dashes only, so it is safe in a header and on any disk."""
    slug = re.sub(r"[^a-z0-9]+", "-", plan.vendor.lower())[:60].strip("-")
    return f"revocation-plan-{slug or 'vendor'}-{plan.generated_at:%Y-%m-%d}.md"
