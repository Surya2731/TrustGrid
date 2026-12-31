"""Which list each kind of CSV export holds, and how (UI-11).

An export asks the list's own route for its rows. So the filters mean the same, the order is the
same, and whatever a role is not told on the page it is not told in the file either.
"""

import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from operator import attrgetter
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from trustgrid.api.routes.alerts import list_alerts
from trustgrid.api.routes.audit import list_audit
from trustgrid.api.routes.exposure import list_infrastructure
from trustgrid.api.routes.identities import list_identities
from trustgrid.api.routes.incidents import list_incidents
from trustgrid.api.routes.integrations import list_integrations
from trustgrid.api.routes.response import list_runs
from trustgrid.api.routes.risk import list_risk
from trustgrid.api.routes.supply import list_findings
from trustgrid.api.schemas_platform import ExportKind
from trustgrid.auth.permissions import Permission, permissions_of
from trustgrid.auth.service import AuthContext
from trustgrid.core.errors import ForbiddenError, InvalidRequestError
from trustgrid.db.models import IdentityRecord, IntegrationRecord
from trustgrid.db.report_repository import organization_names, owners
from trustgrid.db.snapshot import hold_still
from trustgrid.reporting.csv_file import Column, cell

AT_ONCE = 2000  # rows of one query
_ALL = 10**9  # for lists that are worked out as a whole, whatever page is asked for
Filters = Mapping[str, str]  # only those that were given


@dataclass(frozen=True)
class Caller:
    request: Request
    auth: AuthContext
    session: Session


Choice = tuple[str, ...]
_NO_CONTROL = re.compile(r"[^\x00-\x1f\x7f]*")  # as the list of identities asks for
_SEVERITY: Choice = ("low", "medium", "high", "critical")
_CLASS: Choice = ("human", "machine", "ai_agent", "shadow", "unclassified")


@dataclass(frozen=True)
class Export:
    needs: Permission
    filters: Mapping[str, Choice | re.Pattern[str] | None]  # what each may be; None: any text
    rows: Callable[[Caller, Filters], Iterator[Any]]
    columns: Sequence[Column]


def _same(*names: str) -> list[Column]:
    """Columns that are called what the API calls them."""
    return [(name, attrgetter(name)) for name in names]


def _paged(ask: Callable[[int], Any]) -> Iterator[Any]:
    """Page after page, until the list has no more."""
    number, seen = 1, 0
    while True:
        page = ask(number)
        yield from page.items
        seen += len(page.items)
        if not page.items or seen >= page.total:
            return
        number += 1


def _identities(c: Caller, f: Filters) -> Iterator[Any]:
    status = f.get("status")
    yield from list_identities(
        c.request, c.auth, c.session,
        identity_class=f.get("identity_class"),  # type: ignore[arg-type]
        source=f.get("source"), search=f.get("q"),
        enabled=None if status in (None, "stale") else status == "enabled",
        stale=True if status == "stale" else None, sort="risk", page_size=_ALL,
    ).items  # fmt: skip


def _findings(c: Caller, f: Filters) -> Iterator[Any]:
    yield from list_risk(
        c.request, c.auth, c.session, source=f.get("source"), page_size=_ALL,
        level=f.get("severity"),  # type: ignore[arg-type]
        identity_class=f.get("identity_class"),  # type: ignore[arg-type]
    ).items  # fmt: skip


def _integrations(c: Caller, f: Filters) -> Iterator[Any]:
    status = f.get("status")
    yield from list_integrations(
        c.request, c.auth, c.session, source=f.get("source"), search=f.get("q"),
        risk=f.get("severity"),  # type: ignore[arg-type]
        kind=f.get("type"),  # type: ignore[arg-type]
        flagged=None if status is None else status == "flagged", page_size=_ALL,
    ).items  # fmt: skip


def _incidents(c: Caller, f: Filters) -> Iterator[Any]:
    status = f.get("status")
    return _paged(
        lambda page: list_incidents(
            c.auth, c.session, q=f.get("q"), assignee=f.get("assignee"),
            status=None if status == "active" else status,  # type: ignore[arg-type]
            active=True if status == "active" else None,
            severity=f.get("severity"),  # type: ignore[arg-type]
            page=page, page_size=AT_ONCE,
        )
    )  # fmt: skip


def _alerts(c: Caller, f: Filters) -> Iterator[Any]:
    return _paged(
        lambda page: list_alerts(
            c.auth, c.session, entity=f.get("q"), rule_id=f.get("rule_id"),
            incident_id=f.get("incident_id"),
            status=f.get("status"),  # type: ignore[arg-type]
            severity=f.get("severity"),  # type: ignore[arg-type]
            page=page, page_size=AT_ONCE,
        )
    )  # fmt: skip


def _packages(c: Caller, f: Filters) -> Iterator[Any]:
    yield from list_findings(
        c.request, c.auth, c.session, q=f.get("q"), page_size=_ALL,
        severity=f.get("severity"),  # type: ignore[arg-type]
    ).items  # fmt: skip


def _infrastructure(c: Caller, f: Filters) -> Iterator[Any]:
    yield from list_infrastructure(
        c.request,
        c.auth,
        c.session,
        kind=f.get("type"),  # type: ignore[arg-type]
    ).items


def _runs(c: Caller, f: Filters) -> Iterator[Any]:
    return _paged(
        lambda page: list_runs(
            c.auth, c.session, incident_id=f.get("incident_id"),
            status=f.get("status"),  # type: ignore[arg-type]
            page=page, page_size=AT_ONCE,
        )
    )  # fmt: skip


def _audit(c: Caller, f: Filters) -> Iterator[Any]:
    return _paged(
        lambda page: list_audit(c.auth, c.session, action=f.get("q"), page=page, page_size=AT_ONCE)
    )


def _json(values: Mapping[str, Any] | None) -> str:
    return "; ".join(f"{k}={cell(v)}" for k, v in (values or {}).items())


_READ = Permission.IDENTITIES_READ
EXPORTS: dict[ExportKind, Export] = {
    "identities": Export(
        _READ,
        {"q": _NO_CONTROL, "source": None, "status": ("enabled", "disabled", "stale"),
         "identity_class": _CLASS},
        _identities,
        [
            *_same("name", "external_id", "source"),
            ("class", attrgetter("identity_class")),
            *_same("enabled", "owner", "last_login", "account_created", "risk_level",
                   "risk_score"),
            ("stale", attrgetter("hygiene.flagged")),
            *_same("synthetic", "organization", "id"),
        ],
    ),
    "findings": Export(
        _READ,
        {"severity": _SEVERITY, "source": None, "identity_class": _CLASS},
        _findings,
        [
            *_same("name", "external_id", "source"),
            ("class", attrgetter("identity_class")),
            *_same("enabled", "level", "score", "top_category", "top_reason", "organization",
                   "identity_id"),
        ],
    ),
    "integrations": Export(
        _READ,
        {"q": None, "source": None, "severity": ("unknown", *_SEVERITY),
         "status": ("flagged", "not_flagged"),
         "type": ("oauth_app", "api_key", "service_principal", "connector", "webhook", "other")},
        _integrations,
        _same("name", "vendor", "source", "kind", "external_id", "enabled", "risk", "scope_count",
              "unrecognised_scopes", "finding_count", "worst_severity", "owner", "granted_by",
              "granted_at", "last_used", "usage_known", "organization", "id"),
    ),
    "incidents": Export(
        Permission.INCIDENTS_READ,
        {"q": None, "severity": _SEVERITY, "assignee": None,
         "status": ("open", "investigating", "contained", "closed", "active")},
        _incidents,
        _same("reference", "title", "status", "severity", "priority", "entities", "surfaces",
              "labels", "alert_count", "first_seen", "last_seen", "opened_at", "contained_at",
              "closed_at", "time_to_exfil_minutes", "assignee_email", "synthetic",
              "organization", "organization_id", "id"),
    ),
    "alerts": Export(
        Permission.INCIDENTS_READ,
        {"q": None, "severity": _SEVERITY, "status": ("open", "acknowledged", "dismissed"),
         "rule_id": None, "incident_id": None},
        _alerts,
        _same("rule_id", "rule_name", "severity", "priority", "status", "status_reason", "entity",
              "message", "technique", "tactic", "surfaces", "sources", "first_seen", "last_seen",
              "detected_at", "event_count", "occurrences", "incident_reference", "synthetic",
              "organization", "organization_id", "id"),
    ),
    "packages": Export(
        Permission.SUPPLY_READ,
        {"q": None, "severity": _SEVERITY},
        _packages,
        [
            *_same("project", "owner"),
            ("ecosystem", attrgetter("package.ecosystem")),
            ("package", attrgetter("package.name")),
            ("version", attrgetter("package.version")),
            ("requirement", attrgetter("package.requirement")),
            ("direct", attrgetter("package.direct")),
            ("path", lambda f: " > ".join(f.package.path)),
            *_same("severity", "kind", "advisory_id", "aliases", "title", "fixed_in", "certain",
                   "organization", "organization_id", "project_id"),
        ],
    ),
    "infrastructure": Export(
        Permission.SUPPLY_READ,
        {"type": ("hypervisor", "vpn", "firewall", "edge", "management", "other")},
        _infrastructure,
        [
            *_same("name", "kind", "vendor", "product", "version", "address", "owner",
                   "environment", "internet_facing", "log_source_id", "last_event_at",
                   "known_exploited", "controls"),
            ("findings", lambda a: [f"{f.severity}: {f.text}" for f in a.findings]),
            *_same("synthetic", "organization", "organization_id", "id"),
        ],
    ),
    "runs": Export(
        Permission.RESPONSE_READ,
        {"incident_id": None,
         "status": ("waiting_approval", "running", "done", "failed", "blocked", "rejected",
                    "rolled_back")},
        _runs,
        _same("reference", "playbook_id", "playbook_name", "playbook_version",
              "incident_reference", "status", "dry_run", "live", "started_by_rule", "affected",
              "blocked_reasons", "requested_by", "decided_by", "decision_reason", "created_at",
              "finished_at", "organization", "organization_id", "id"),
    ),
    "audit": Export(
        Permission.AUDIT_READ,
        {"q": None},
        _audit,
        [
            *_same("seq", "occurred_at", "action"),
            ("actor_email", attrgetter("actor.email")),
            ("actor_role", attrgetter("actor.role")),
            *_same("target_type", "target_id"),
            ("before", lambda e: _json(e.before)),
            ("after", lambda e: _json(e.after)),
            *_same("organization", "organization_id", "request_id", "id"),
        ],
    ),
}  # fmt: skip


def refuse_unknown(request: Request, known: Mapping[str, object]) -> None:
    """A misspelt filter must not go unnoticed: the file would hold the whole list, and look as
    if it held what was asked for. The same goes for one given twice, of which one would count."""
    asked = Counter(name for name, _ in request.query_params.multi_items())
    if unknown := sorted(asked.keys() - known.keys()):
        raise InvalidRequestError(
            f"There is no filter {', '.join(n[:40] for n in unknown[:5])}. "
            f"There are: {', '.join(sorted(known))}"
        )
    if twice := [name for name, n in asked.items() if n > 1]:
        raise InvalidRequestError(f"Give this filter only once: {', '.join(sorted(twice))}")


def _whose(kind: ExportKind, session: Session) -> Callable[[Any], str | None]:
    """The name of the organization a row belongs to: numbers such as INC-0001 are in each of them.
    These three lists do not say which it is, so it is looked up by what the row is about."""
    names = organization_names(session)
    if kind in ("identities", "findings", "integrations"):
        by_id = owners(session, IntegrationRecord if kind == "integrations" else IdentityRecord)
        key = attrgetter("identity_id" if kind == "findings" else "id")
        return lambda row: names.get(by_id.get(key(row), ""))
    return lambda row: names.get(row.organization_id)


def rows_of(
    kind: ExportKind, caller: Caller, given: Mapping[str, str | None]
) -> tuple[Sequence[Column], Iterator[Any]]:
    """The columns and rows of a list, for somebody who may see it."""
    export = EXPORTS[kind]
    if export.needs not in permissions_of(caller.auth.user.role):
        raise ForbiddenError
    filters = {name: value for name, value in given.items() if value}
    for name, value in filters.items():
        if name not in export.filters:
            known = ", ".join(sorted(export.filters))
            raise InvalidRequestError(f"The list of {kind} has no filter {name}. It has: {known}")
        allowed = export.filters[name]
        if isinstance(allowed, re.Pattern):
            if not allowed.fullmatch(value):
                raise InvalidRequestError(f"{name} holds characters that cannot be shown")
        elif allowed is not None and value not in allowed:
            raise InvalidRequestError(f"{name} must be one of: {', '.join(allowed)}")
    hold_still(caller.session)
    whose = _whose(kind, caller.session)
    columns = [(name, whose if name == "organization" else get) for name, get in export.columns]
    return columns, export.rows(caller, filters)
