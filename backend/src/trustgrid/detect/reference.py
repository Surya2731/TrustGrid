"""The reference lists of one organization, from the database (TEL-05).

Entries that people keep are read at once: a few rows. What comes from the inventory (who is an
administrator, which keys are old) means judging every identity, so it is worked out only when an
event gets as far as asking for it: a run in which nobody granted an app access never does. That
happens while the rules run, so the session must still be open and in the same organization.

Nothing imported means not known, and such a list makes its rules silent (see lists.py).
"""

from collections import defaultdict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from functools import cache, partial
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.db.reference_repository import ReferenceRepository
from trustgrid.db.repositories import (
    CredentialRepository,
    IdentityRepository,
    IntegrationRepository,
)
from trustgrid.db.tenancy import current_organization, scope_session
from trustgrid.detect.lists import INVENTORY_LISTS, LISTS, Listed, ListEntry, ReferenceLists
from trustgrid.identity.correlation_service import emails_of
from trustgrid.identity.credentials import analyze_credentials
from trustgrid.identity.privilege import privileged_bases
from trustgrid.trustmap.service import judge_all


@contextmanager
def _scoped(session: Session, organization_id: str) -> Iterator[None]:
    before = current_organization(session)
    scope_session(session, organization_id)
    try:
        yield
    finally:
        scope_session(session, before)


class _Inventory:
    def __init__(
        self, session: Session, settings: Settings, organization_id: str, now: datetime
    ) -> None:
        self._session, self._settings, self._now = session, settings, now
        self._organization_id = organization_id
        self._admins: dict[str, Any] | None = None  # id -> row; worked out once for two lists

    def read(self, name: str) -> list[Listed] | None:
        with _scoped(self._session, self._organization_id):
            found: list[Listed] | None = getattr(self, f"_{name}")()
            return found

    def _privileged(self) -> dict[str, Any]:
        if self._admins is None:
            rows = {row.id: row for row in IdentityRepository(self._session).orphan_rows()}
            bases = privileged_bases(self._session, self._settings, rows, self._now)
            self._admins = {i: row for i, row in rows.items() if bases[i]}
        return self._admins

    def _admin_accounts(self) -> list[Listed] | None:
        if IdentityRepository(self._session).count() == 0:
            return None
        logins = {
            login
            for row in self._privileged().values()
            for login in (row.external_id, *emails_of(row.external_id, row.raw_attributes or {}))
        }
        return [ListEntry(login) for login in sorted(logins)]

    def _old_keys(self) -> list[tuple[Any, list[Any], bool]] | None:
        """(identity, its overdue keys, whether that is every key it has in use)"""
        repository = CredentialRepository(self._session)
        if repository.count() == 0:
            return None
        held: dict[str, list[Any]] = defaultdict(list)
        admins = self._privileged()
        for row in repository.all_with_identity():
            if row.identity_id in admins and row.active and row.type != "password":
                held[row.identity_id].append(row)
        found = []
        for identity_id, rows in held.items():
            analysis = analyze_credentials(
                rows,
                self._now,
                privileged_basis="privileged",
                privileged_limit_days=self._settings.key_max_age_days,
                standard_limit_days=self._settings.key_max_age_standard_days,
            )
            old = [s.credential for s in analysis.statuses if s.state == "overdue"]
            if old:
                found.append((admins[identity_id], old, len(old) == len(rows)))
        return found

    def _overdue_since(self, key: Any) -> datetime:
        since: datetime = key.issued_at + timedelta(days=self._settings.key_max_age_days)
        return since

    def _old_privileged_keys(self) -> list[Listed] | None:
        old = self._old_keys()
        if old is None:
            return None
        return [
            ListEntry(key.credential_id, starts_at=self._overdue_since(key))
            for _, keys, _ in old
            for key in keys
        ]

    def _old_key_accounts(self) -> list[Listed] | None:
        """The AWS credential report numbers the keys and does not give their ids. When every key
        an account has is old, the one it used is."""
        old = self._old_keys()
        if old is None:
            return None
        return [
            ListEntry(row.external_id, starts_at=max(self._overdue_since(k) for k in keys))
            for row, keys, every in old
            if every
        ]

    def _dormant_integrations(self) -> list[Listed] | None:
        judged, _ = judge_all(self._session, self._settings, self._now)
        if not judged:
            return None
        return [
            ListEntry(name)
            for j in judged
            if j.analysis.activity == "dormant"
            for name in {j.row.external_id, j.row.name}
        ]

    def _known_integrations(self) -> list[Listed] | None:
        rows = IntegrationRepository(self._session).all()
        return [ListEntry(n) for r in rows for n in {r.external_id, r.name}] if rows else None

    def _infrastructure_assets(self) -> list[Listed] | None:
        names = ReferenceRepository(self._session).infrastructure_names()
        return [ListEntry(name) for name in names] or None


def reference_lists(
    session: Session, settings: Settings, organization_id: str, now: datetime
) -> ReferenceLists:
    """The lists for the events of this organization, and of no other."""
    kept: dict[str, list[Listed]] = {name: [] for name in LISTS}
    with _scoped(session, organization_id):
        for row in ReferenceRepository(session).all():
            if row.list_name in kept:
                kept[row.list_name].append(
                    ListEntry(row.value, row.scope, row.starts_at, row.ends_at)
                )
    inventory = _Inventory(session, settings, organization_id, now)
    return ReferenceLists(
        {**kept, **{name: partial(inventory.read, name) for name in INVENTORY_LISTS}}
    )


def lists_by_organization(
    session: Session, settings: Settings, now: datetime
) -> Callable[[str], ReferenceLists]:
    """For `run_rules`, which may look at several organizations at once."""
    return cache(lambda organization_id: reference_lists(session, settings, organization_id, now))
