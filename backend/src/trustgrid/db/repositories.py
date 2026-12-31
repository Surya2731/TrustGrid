"""Repositories: the only place SQL is written. They take and return schema models, never ORM
objects, and never commit; the caller's session_scope does that."""

import json
from collections.abc import Collection, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast
from uuid import uuid4

from sqlalchemy import (
    ColumnElement,
    CompoundSelect,
    Row,
    Select,
    Table,
    and_,
    case,
    delete,
    false,
    func,
    insert,
    not_,
    or_,
    select,
    true,
    union,
    update,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from trustgrid.core.errors import ConflictError, NotFoundError
from trustgrid.db.dialect import event_arrival_column
from trustgrid.db.models import (
    AccessLinkRecord,
    CollectorRecord,
    CollectorRunRecord,
    CorrelationDecisionRecord,
    CredentialRecord,
    DatasetPurgeRecord,
    EventRecord,
    HrRecord,
    IdentityRecord,
    ImportRecord,
    IntegrationRecord,
    MfaRecord,
    OrganizationRecord,
    PermissionGrantRecord,
    QuarantineRecord,
    ReferenceEntryRecord,
    RoleGrantRecord,
)
from trustgrid.db.rule_setting_repository import RuleSettingRepository as RuleSettingRepository
from trustgrid.db.scrub import scrub
from trustgrid.db.tenancy import current_organization, organization_for_insert
from trustgrid.detect.engine import DetectEvent
from trustgrid.detect.needs import FIRST_COLUMNS, EventsRead, Kind, Needs, shares
from trustgrid.identity.permissions import UNBOUNDED_SCOPES
from trustgrid.identity.shared import EXEMPT_CLASSES, INTERACTIVE_ACTIONS
from trustgrid.schemas.credential import Credential
from trustgrid.schemas.dataset import DatasetSummary, LiveChangesLeft, PurgeResult
from trustgrid.schemas.event import Event
from trustgrid.schemas.identity import Identity, IdentityClass
from trustgrid.schemas.imports import ImportReport
from trustgrid.schemas.ingest import QuarantineEntry
from trustgrid.schemas.mfa import MFA_EXEMPT_CLASSES, MfaMethod
from trustgrid.schemas.permission import PermissionGrant
from trustgrid.schemas.role import RoleGrant


def _flush_or_conflict(session: Session, message: str) -> None:
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise ConflictError(message) from None


_IDENTITY_COLUMNS = (
    IdentityRecord.id,
    IdentityRecord.source,
    IdentityRecord.external_id,
    IdentityRecord.name,
    IdentityRecord.identity_class,
    IdentityRecord.enabled,
    IdentityRecord.last_login,
    IdentityRecord.account_created,
    IdentityRecord.owner,
    IdentityRecord.class_source,
    IdentityRecord.class_rule,
    IdentityRecord.class_reason,
    IdentityRecord.raw_attributes,
    IdentityRecord.synthetic,
    IdentityRecord.created_at,
    IdentityRecord.updated_at,
)


def _identity_from(record: Any) -> Identity:
    identity_class = IdentityClass(record.identity_class) if record.identity_class else None
    class_source: Literal["source", "rule"] | None = record.class_source
    if identity_class is not None and not class_source:
        class_source = "source"
    return Identity.model_construct(
        id=record.id,
        source=record.source,
        external_id=record.external_id,
        name=record.name,
        identity_class=identity_class,
        enabled=record.enabled,
        last_login=record.last_login,
        account_created=record.account_created,
        owner=record.owner,
        class_source=class_source,
        class_rule=record.class_rule,
        class_reason=record.class_reason,
        raw_attributes=record.raw_attributes if record.raw_attributes is not None else {},
        synthetic=record.synthetic,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


class IdentityRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, identity: Identity) -> Identity:
        now = datetime.now(UTC)
        record = IdentityRecord(
            id=identity.id,
            organization_id=organization_for_insert(self._session),
            source=identity.source,
            external_id=identity.external_id,
            name=identity.name,
            identity_class=identity.identity_class.value if identity.identity_class else None,
            enabled=identity.enabled,
            last_login=identity.last_login,
            account_created=identity.account_created,
            owner=identity.owner,
            class_source=identity.class_source,
            class_rule=identity.class_rule,
            class_reason=identity.class_reason,
            raw_attributes=identity.raw_attributes,
            synthetic=identity.synthetic,
            created_at=now,
            updated_at=now,
        )
        self._session.add(record)
        _flush_or_conflict(self._session, "Identity already exists for this source and external id")
        return _identity_from(record)

    def get(self, identity_id: str) -> Identity | None:
        record = self._session.get(IdentityRecord, identity_id)
        return None if record is None else _identity_from(record)

    def get_by_external_id(self, source: str, external_id: str) -> Identity | None:
        record = self._session.scalars(
            select(IdentityRecord).where(
                IdentityRecord.source == source, IdentityRecord.external_id == external_id
            )
        ).first()
        return None if record is None else _identity_from(record)

    def update(self, identity: Identity) -> Identity:
        record = self._session.get(IdentityRecord, identity.id)
        if record is None:
            raise NotFoundError("Identity not found")
        record.source = identity.source
        record.external_id = identity.external_id
        record.name = identity.name
        record.identity_class = identity.identity_class.value if identity.identity_class else None
        record.enabled = identity.enabled
        record.last_login = identity.last_login
        record.account_created = identity.account_created
        record.owner = identity.owner
        record.class_source = identity.class_source
        record.class_rule = identity.class_rule
        record.class_reason = identity.class_reason
        record.raw_attributes = identity.raw_attributes
        record.synthetic = identity.synthetic
        record.updated_at = datetime.now(UTC)
        _flush_or_conflict(self._session, "Identity already exists for this source and external id")
        return _identity_from(record)

    def search(
        self,
        *,
        identity_class: str | None = None,
        source: str | None = None,
        enabled: bool | None = None,
        text: str | None = None,
        stale: bool | None = None,
        stale_before: datetime | None = None,
        limit: int | None = 50,
        offset: int = 0,
    ) -> tuple[list[Identity], int]:
        """One page of the inventory plus the total that matches. Ordered by name, then id.
        limit=None returns every match.

        identity_class "unclassified" matches identities with no class yet. `text` is matched,
        ignoring case, against name, external id and owner; LIKE wildcards in it are escaped so it
        is always plain text. `stale` (with `stale_before`, the latest time that still counts as
        unused) keeps only the accounts IDN-03 flags, or only the others: it is the same rule as
        identity.hygiene.evaluate, written as a query.
        """
        conditions: list[ColumnElement[bool]] = []
        if stale is not None:
            if stale_before is None:
                raise ValueError("stale_before is required with stale")
            flagged = and_(
                IdentityRecord.enabled.is_(True),
                or_(
                    and_(
                        IdentityRecord.last_login.is_not(None),
                        IdentityRecord.last_login <= stale_before,
                    ),
                    and_(
                        IdentityRecord.last_login.is_(None),
                        IdentityRecord.account_created.is_not(None),
                        IdentityRecord.account_created <= stale_before,
                    ),
                ),
            )
            conditions.append(flagged if stale else not_(flagged))
        if identity_class == "unclassified":
            conditions.append(IdentityRecord.identity_class.is_(None))
        elif identity_class is not None:
            conditions.append(IdentityRecord.identity_class == identity_class)
        if source is not None:
            conditions.append(IdentityRecord.source == source)
        if enabled is not None:
            conditions.append(IdentityRecord.enabled == enabled)
        if text:
            escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            pattern = f"%{escaped}%"
            conditions.append(
                or_(
                    IdentityRecord.name.ilike(pattern, escape="\\"),
                    IdentityRecord.external_id.ilike(pattern, escape="\\"),
                    IdentityRecord.owner.ilike(pattern, escape="\\"),
                )
            )
        query = (
            select(*_IDENTITY_COLUMNS)
            .where(*conditions)
            .order_by(func.lower(IdentityRecord.name), IdentityRecord.id)
        )
        if limit is not None:
            total = (
                self._session.scalar(
                    select(func.count()).select_from(IdentityRecord).where(*conditions)
                )
                or 0
            )
            query = query.limit(limit).offset(offset)
            return [_identity_from(row) for row in self._session.execute(query)], total
        items = [_identity_from(row) for row in self._session.execute(query)]
        return items, len(items)

    def existing_by_key(self, sources: set[str]) -> dict[tuple[str, str], Row[Any]]:
        """Stored identities from the given sources as light rows, keyed by (source, external_id).

        Rows carry the same field names as Identity but skip model validation, which matters when
        an import compares hundreds of thousands of them.
        """
        columns = (
            IdentityRecord.id,
            IdentityRecord.source,
            IdentityRecord.external_id,
            IdentityRecord.name,
            IdentityRecord.identity_class,
            IdentityRecord.enabled,
            IdentityRecord.last_login,
            IdentityRecord.account_created,
            IdentityRecord.owner,
            IdentityRecord.class_source,
            IdentityRecord.class_rule,
            IdentityRecord.class_reason,
            IdentityRecord.raw_attributes,
            IdentityRecord.synthetic,
        )
        rows = self._session.execute(select(*columns).where(IdentityRecord.source.in_(sources)))
        return {(row.source, row.external_id): row for row in rows}

    @staticmethod
    def _values(identity: Identity) -> dict[str, Any]:
        return {
            "name": identity.name,
            "identity_class": identity.identity_class.value if identity.identity_class else None,
            "enabled": identity.enabled,
            "last_login": identity.last_login,
            "account_created": identity.account_created,
            "owner": identity.owner,
            "class_source": identity.class_source,
            "class_rule": identity.class_rule,
            "class_reason": identity.class_reason,
            "raw_attributes": identity.raw_attributes,
            "synthetic": identity.synthetic,
        }

    def for_classification(self) -> list[Row[Any]]:
        """Identities whose class is not stated by the source, as light rows (IDN-02).

        Read fully before anything is written, so the read never overlaps the updates.
        """
        columns = (
            IdentityRecord.id,
            IdentityRecord.source,
            IdentityRecord.external_id,
            IdentityRecord.name,
            IdentityRecord.owner,
            IdentityRecord.raw_attributes,
            IdentityRecord.identity_class,
            IdentityRecord.class_source,
            IdentityRecord.class_rule,
            IdentityRecord.class_reason,
        )
        query = select(*columns).where(
            or_(IdentityRecord.class_source.is_(None), IdentityRecord.class_source == "rule")
        )
        return list(self._session.execute(query).yield_per(5000))

    def accounts_in_sources(self, sources: frozenset[str]) -> list[Row[Any]]:
        """Login, name and attributes of every identity in the given sources (IDN-02)."""
        if not sources:
            return []
        query = select(
            IdentityRecord.source,
            IdentityRecord.external_id,
            IdentityRecord.name,
            IdentityRecord.raw_attributes,
        ).where(func.lower(IdentityRecord.source).in_(sources))
        return list(self._session.execute(query).yield_per(5000))

    def set_classes(self, rows: list[dict[str, Any]]) -> None:
        """Store classification results (matched by id). The update time is left alone: a
        derived label is not a change to the record."""
        if rows:
            self._session.execute(update(IdentityRecord), rows)

    def add_many(self, identities: list[Identity]) -> None:
        """Insert new identities in one bulk statement. A duplicate raises ConflictError."""
        if not identities:
            return
        now = datetime.now(UTC)
        organization_id = organization_for_insert(self._session)
        rows = [
            {
                "id": i.id,
                "organization_id": organization_id,
                "source": i.source,
                "external_id": i.external_id,
                **self._values(i),
                "created_at": now,
                "updated_at": now,
            }
            for i in identities
        ]
        try:
            self._session.execute(insert(IdentityRecord), rows)
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("Identity already exists for this source and external id") from None

    def update_many(self, identities: list[Identity]) -> None:
        """Update existing identities (matched by id) in one bulk statement."""
        if not identities:
            return
        now = datetime.now(UTC)
        rows = [{"id": i.id, **self._values(i), "updated_at": now} for i in identities]
        self._session.execute(update(IdentityRecord), rows)

    def attributes_for(self, identity_ids: set[str]) -> dict[str, dict[str, Any]]:
        """raw_attributes of the given identities."""
        found: dict[str, dict[str, Any]] = {}
        ids = list(identity_ids)
        for start in range(0, len(ids), 500):
            rows = self._session.execute(
                select(IdentityRecord.id, IdentityRecord.raw_attributes).where(
                    IdentityRecord.id.in_(ids[start : start + 500])
                )
            )
            found.update({row.id: row.raw_attributes for row in rows})
        return found

    def count_mfa_applicable(self, source: str | None = None) -> int:
        """Identities the MFA summary is about: enabled, and not a machine or an AI agent."""
        statement = (
            select(func.count())
            .select_from(IdentityRecord)
            .where(
                IdentityRecord.enabled.is_(True),
                IdentityRecord.identity_class.is_(None)
                | IdentityRecord.identity_class.not_in(MFA_EXEMPT_CLASSES),
            )
        )
        if source is not None:
            statement = statement.where(IdentityRecord.source == source)
        return self._session.scalar(statement) or 0

    def name_rows(self, source: str | None = None) -> list[Any]:
        """The few columns the shared-account scan reads, for every identity."""
        statement = select(
            IdentityRecord.id,
            IdentityRecord.organization_id,
            IdentityRecord.source,
            IdentityRecord.external_id,
            IdentityRecord.name,
            IdentityRecord.enabled,
            IdentityRecord.identity_class,
        )
        if source is not None:
            statement = statement.where(IdentityRecord.source == source)
        return list(self._session.execute(statement).all())

    def orphan_rows(self, source: str | None = None) -> list[Any]:
        """The columns the orphaned-account scan reads, for every identity (IDN-12)."""
        statement = select(
            IdentityRecord.id,
            IdentityRecord.organization_id,
            IdentityRecord.source,
            IdentityRecord.external_id,
            IdentityRecord.name,
            IdentityRecord.enabled,
            IdentityRecord.identity_class,
            IdentityRecord.last_login,
            IdentityRecord.raw_attributes,
        )
        if source is not None:
            statement = statement.where(IdentityRecord.source == source)
        return list(self._session.execute(statement).all())

    def organizations_for(self, identity_ids: set[str]) -> dict[str, str]:
        """The organization of each of these identities."""
        found: dict[str, str] = {}
        ids = list(identity_ids)
        for start in range(0, len(ids), 500):
            rows = self._session.execute(
                select(IdentityRecord.id, IdentityRecord.organization_id).where(
                    IdentityRecord.id.in_(ids[start : start + 500])
                )
            )
            found.update({row.id: row.organization_id for row in rows})
        return found

    def organization_of(self, identity_id: str) -> str | None:
        return self._session.scalar(
            select(IdentityRecord.organization_id).where(IdentityRecord.id == identity_id)
        )

    def holders(self, external_ids: set[str]) -> dict[tuple[str, str], int]:
        """How many identities hold each of these logins (in any source), by (organization,
        login). At most some hundred logins."""
        rows = self._session.execute(
            select(IdentityRecord.organization_id, IdentityRecord.external_id, func.count())
            .where(IdentityRecord.external_id.in_(sorted(external_ids)))
            .group_by(IdentityRecord.organization_id, IdentityRecord.external_id)
        )
        return {(row[0], row[1]): row[2] for row in rows}

    def ids_by_key(self, sources: set[str]) -> dict[tuple[str, str], str]:
        """Identity ids for the given sources, keyed by (source, external_id)."""
        rows = self._session.execute(
            select(IdentityRecord.source, IdentityRecord.external_id, IdentityRecord.id).where(
                IdentityRecord.source.in_(sources)
            )
        )
        return {(row.source, row.external_id): row.id for row in rows}

    def delete(self, identity_id: str) -> None:
        record = self._session.get(IdentityRecord, identity_id)
        if record is None:
            raise NotFoundError("Identity not found")
        self._session.delete(record)
        self._session.flush()

    def list(self, *, limit: int = 100, offset: int = 0) -> list[Identity]:
        records = self._session.scalars(
            select(IdentityRecord)
            .order_by(IdentityRecord.created_at, IdentityRecord.source, IdentityRecord.external_id)
            .limit(limit)
            .offset(offset)
        )
        return [_identity_from(record) for record in records]

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(IdentityRecord)) or 0

    def people_by_organization(self) -> dict[str, int]:
        """How many human identities each organization in scope has."""
        rows = self._session.execute(
            select(IdentityRecord.organization_id, func.count())
            .where(IdentityRecord.identity_class == "human")
            .group_by(IdentityRecord.organization_id)
        )
        return dict(rows.tuples().all())


def _event_values(event: Event, organization_id: str) -> dict[str, Any]:
    return {
        "id": event.id,
        "organization_id": organization_id,
        "ts": event.ts,
        "source_type": event.source_type.value,
        "source_id": event.source_id,
        "surface": event.surface.value,
        "actor_id": event.actor.id,
        "actor_type": event.actor.type.value,
        "actor_name": event.actor.name,
        "action": event.action,
        "target_type": event.target.type if event.target else None,
        "target_id": event.target.id if event.target else None,
        "outcome": event.outcome.value,
        "src_ip": event.src_ip,
        "device_id": event.device_id,
        "session_id": event.session_id,
        "geo": event.geo.model_dump() if event.geo else None,
        "attributes": event.attributes,
        "raw": event.raw,
        "synthetic": event.synthetic,
    }


def _event_record(event: Event, organization_id: str) -> EventRecord:
    return EventRecord(**_event_values(event, organization_id))


def _event_from(record: EventRecord) -> Event:
    data: dict[str, Any] = {
        "id": record.id,
        "ts": record.ts,
        "source_type": record.source_type,
        "source_id": record.source_id,
        "surface": record.surface,
        "actor": {"id": record.actor_id, "type": record.actor_type, "name": record.actor_name},
        "action": record.action,
        "outcome": record.outcome,
        "src_ip": record.src_ip,
        "device_id": record.device_id,
        "session_id": record.session_id,
        "geo": record.geo,
        "attributes": record.attributes,
        "raw": record.raw,
        "synthetic": record.synthetic,
    }
    if record.target_type is not None and record.target_id is not None:
        data["target"] = {"type": record.target_type, "id": record.target_id}
    return Event.model_validate(data)


def _grant_from(record: PermissionGrantRecord) -> PermissionGrant:
    return PermissionGrant(
        id=record.id,
        identity_id=record.identity_id,
        permission=record.permission,
        scope=record.scope,
        granted_at=record.granted_at,
        last_used=record.last_used,
        usage_known=record.usage_known,
        synthetic=record.synthetic,
    )


def _only(column: Any, wanted: set[str] | None) -> list[ColumnElement[bool]]:
    """No condition, or one for a few ids: at most some hundred, since each is a bound value."""
    return [] if wanted is None else [column.in_(sorted(wanted))]


class GrantRepository:
    def wildcard_permissions(self, identity_ids: set[str]) -> list[tuple[str, str]]:
        """(identity_id, permission) of the permissions of these identities that contain a *."""
        return _wildcard_permissions(self._session, identity_ids)

    """Permission grants (IDN-04). Like the other repositories, it never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    @staticmethod
    def _values(grant: PermissionGrant) -> dict[str, Any]:
        return {
            "granted_at": grant.granted_at,
            "last_used": grant.last_used,
            "usage_known": grant.usage_known,
            "synthetic": grant.synthetic,
        }

    def existing_by_key(self, sources: set[str]) -> dict[tuple[str, str, str], Any]:
        """Stored grants of identities from these sources, keyed by (identity, permission, scope).
        Light rows: no model validation, since an import compares a great many of them."""
        rows = self._session.execute(
            select(
                PermissionGrantRecord.id,
                PermissionGrantRecord.identity_id,
                PermissionGrantRecord.permission,
                PermissionGrantRecord.scope,
                PermissionGrantRecord.granted_at,
                PermissionGrantRecord.last_used,
                PermissionGrantRecord.usage_known,
            )
            .join(IdentityRecord, IdentityRecord.id == PermissionGrantRecord.identity_id)
            .where(IdentityRecord.source.in_(sources))
        )
        return {(row.identity_id, row.permission, row.scope): row for row in rows}

    def add_many(self, grants: list[PermissionGrant]) -> None:
        if not grants:
            return
        now = datetime.now(UTC)
        rows = [
            {
                "id": g.id,
                "identity_id": g.identity_id,
                "permission": g.permission,
                "scope": g.scope,
                **self._values(g),
                "created_at": now,
                "updated_at": now,
            }
            for g in grants
        ]
        try:
            self._session.execute(insert(PermissionGrantRecord), rows)
        except IntegrityError:
            self._session.rollback()
            raise ConflictError(
                "A grant already exists for this identity, permission and scope"
            ) from None

    def update_many(self, grants: list[PermissionGrant]) -> None:
        """Update existing grants (matched by id) in one bulk statement."""
        if not grants:
            return
        now = datetime.now(UTC)
        self._session.execute(
            update(PermissionGrantRecord),
            [{"id": g.id, **self._values(g), "updated_at": now} for g in grants],
        )

    def for_identity(self, identity_id: str) -> list[PermissionGrant]:
        records = self._session.scalars(
            select(PermissionGrantRecord)
            .where(PermissionGrantRecord.identity_id == identity_id)
            .order_by(PermissionGrantRecord.permission, PermissionGrantRecord.scope)
        )
        return [_grant_from(record) for record in records]

    def all_with_class(self) -> Iterator[tuple[str | None, Any]]:
        """Every grant with its identity's class, grouped by identity (for the org summary).
        Rows, not models, for speed: this can be millions of them."""
        rows = self._session.execute(
            select(
                PermissionGrantRecord.id,
                PermissionGrantRecord.identity_id,
                PermissionGrantRecord.permission,
                PermissionGrantRecord.scope,
                PermissionGrantRecord.granted_at,
                PermissionGrantRecord.last_used,
                PermissionGrantRecord.usage_known,
                IdentityRecord.identity_class,
            )
            .join(IdentityRecord, IdentityRecord.id == PermissionGrantRecord.identity_id)
            .order_by(PermissionGrantRecord.identity_id)
            .execution_options(yield_per=10_000)
        )
        for row in rows:
            yield row.identity_class, row  # the row has the fields the analysis reads

    def all_rows(self, identity_ids: set[str] | None = None) -> Iterator[Any]:
        """Every grant (or those of a few identities), grouped by identity: only what judging
        them reads, for the risk score."""
        yield from self._session.execute(
            select(
                PermissionGrantRecord.identity_id,
                PermissionGrantRecord.permission,
                PermissionGrantRecord.scope,
                PermissionGrantRecord.granted_at,
                PermissionGrantRecord.last_used,
                PermissionGrantRecord.usage_known,
            )
            .join(IdentityRecord, IdentityRecord.id == PermissionGrantRecord.identity_id)
            .where(*_only(PermissionGrantRecord.identity_id, identity_ids))
            .order_by(
                PermissionGrantRecord.identity_id,
                PermissionGrantRecord.permission,
                PermissionGrantRecord.scope,
            )
            .execution_options(yield_per=10_000)
        )

    def risk_summaries(
        self, cutoff: datetime, identity_ids: set[str] | None = None
    ) -> tuple[dict[str, tuple[int, int, int, int]], dict[str, list[str]]]:
        """Per-identity `(used, unused, new, unbounded)` counts plus wildcard permissions.

        Aggregates in SQL so bulk risk scoring does not stream thousands of individual grant rows.
        """
        only_clause = _only(PermissionGrantRecord.identity_id, identity_ids)
        is_used = and_(
            PermissionGrantRecord.usage_known.is_(True),
            PermissionGrantRecord.last_used.is_not(None),
            PermissionGrantRecord.last_used > cutoff,
        )
        is_new = and_(
            PermissionGrantRecord.usage_known.is_(True),
            PermissionGrantRecord.last_used.is_(None),
            PermissionGrantRecord.granted_at.is_not(None),
            PermissionGrantRecord.granted_at > cutoff,
        )
        is_unused = and_(PermissionGrantRecord.usage_known.is_(True), not_(is_used), not_(is_new))
        is_unbounded = func.lower(func.trim(PermissionGrantRecord.scope)).in_(UNBOUNDED_SCOPES)
        summary_rows = self._session.execute(
            select(
                PermissionGrantRecord.identity_id,
                func.sum(case((is_used, 1), else_=0)),
                func.sum(case((is_unused, 1), else_=0)),
                func.sum(case((is_new, 1), else_=0)),
                func.sum(case((is_unbounded, 1), else_=0)),
            )
            .join(IdentityRecord, IdentityRecord.id == PermissionGrantRecord.identity_id)
            .where(*only_clause)
            .group_by(PermissionGrantRecord.identity_id)
        )
        counts: dict[str, tuple[int, int, int, int]] = {
            row[0]: (int(row[1] or 0), int(row[2] or 0), int(row[3] or 0), int(row[4] or 0))
            for row in summary_rows
        }
        wildcards: dict[str, list[str]] = {}
        if counts:
            wildcard_rows = self._session.execute(
                select(PermissionGrantRecord.identity_id, PermissionGrantRecord.permission)
                .join(IdentityRecord, IdentityRecord.id == PermissionGrantRecord.identity_id)
                .where(*only_clause, PermissionGrantRecord.permission.contains("*"))
            )
            for identity_id, permission in wildcard_rows:
                wildcards.setdefault(identity_id, []).append(permission)
        return counts, wildcards

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(PermissionGrantRecord)) or 0


def _wildcard_permissions(session: Session, identity_ids: set[str]) -> list[tuple[str, str]]:
    ids = list(identity_ids)
    found: list[tuple[str, str]] = []
    for start in range(0, len(ids), 500):
        rows = session.execute(
            select(PermissionGrantRecord.identity_id, PermissionGrantRecord.permission).where(
                PermissionGrantRecord.identity_id.in_(ids[start : start + 500]),
                PermissionGrantRecord.permission.contains("*"),
            )
        )
        found.extend((row.identity_id, row.permission) for row in rows)
    return found


class RoleRepository:
    """Role grants (IDN-05). Like the other repositories, it never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    @staticmethod
    def _values(grant: RoleGrant) -> dict[str, Any]:
        return {
            "granted_at": grant.granted_at,
            "expires_at": grant.expires_at,
            "last_used": grant.last_used,
            "usage_known": grant.usage_known,
            "synthetic": grant.synthetic,
        }

    def existing_by_key(self, sources: set[str]) -> dict[tuple[str, str, str], Any]:
        """Stored roles of identities from these sources, keyed by (identity, role, scope)."""
        rows = self._session.execute(
            select(
                RoleGrantRecord.id,
                RoleGrantRecord.identity_id,
                RoleGrantRecord.role,
                RoleGrantRecord.scope,
                RoleGrantRecord.granted_at,
                RoleGrantRecord.expires_at,
                RoleGrantRecord.last_used,
                RoleGrantRecord.usage_known,
            )
            .join(IdentityRecord, IdentityRecord.id == RoleGrantRecord.identity_id)
            .where(IdentityRecord.source.in_(sources))
        )
        return {(row.identity_id, row.role, row.scope): row for row in rows}

    def add_many(self, grants: list[RoleGrant]) -> None:
        if not grants:
            return
        now = datetime.now(UTC)
        rows = [
            {
                "id": g.id,
                "identity_id": g.identity_id,
                "role": g.role,
                "scope": g.scope,
                **self._values(g),
                "created_at": now,
                "updated_at": now,
            }
            for g in grants
        ]
        try:
            self._session.execute(insert(RoleGrantRecord), rows)
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("A role already exists for this identity and scope") from None

    def update_many(self, grants: list[RoleGrant]) -> None:
        if not grants:
            return
        now = datetime.now(UTC)
        self._session.execute(
            update(RoleGrantRecord),
            [{"id": g.id, **self._values(g), "updated_at": now} for g in grants],
        )

    def for_identity(self, identity_id: str) -> list[RoleGrant]:
        records = self._session.scalars(
            select(RoleGrantRecord)
            .where(RoleGrantRecord.identity_id == identity_id)
            .order_by(RoleGrantRecord.role, RoleGrantRecord.scope)
        )
        return [
            RoleGrant(
                id=r.id,
                identity_id=r.identity_id,
                role=r.role,
                scope=r.scope,
                granted_at=r.granted_at,
                expires_at=r.expires_at,
                last_used=r.last_used,
                usage_known=r.usage_known,
                synthetic=r.synthetic,
            )
            for r in records
        ]

    def all_with_identity(self, identity_ids: set[str] | None = None) -> Iterator[Any]:
        """Every role (or those of a few identities) with the fields of its identity that the
        analysis needs, grouped by identity. Rows, not models, for speed. raw_attributes is left
        out; see IdentityRepository.attributes_for."""
        rows = self._session.execute(
            select(
                RoleGrantRecord.identity_id,
                RoleGrantRecord.role,
                RoleGrantRecord.scope,
                RoleGrantRecord.granted_at,
                RoleGrantRecord.expires_at,
                RoleGrantRecord.last_used,
                RoleGrantRecord.usage_known,
                IdentityRecord.source,
                IdentityRecord.external_id,
                IdentityRecord.name,
                IdentityRecord.identity_class,
                IdentityRecord.enabled,
            )
            .join(IdentityRecord, IdentityRecord.id == RoleGrantRecord.identity_id)
            .where(*_only(RoleGrantRecord.identity_id, identity_ids))
            .order_by(RoleGrantRecord.identity_id, RoleGrantRecord.role, RoleGrantRecord.scope)
            .execution_options(yield_per=10_000)
        )
        yield from rows

    def role_expiries(self, identity_ids: set[str]) -> list[tuple[str, str, datetime | None]]:
        """(identity_id, role, expires_at) of the roles of these identities."""
        ids = list(identity_ids)
        found: list[tuple[str, str, datetime | None]] = []
        for start in range(0, len(ids), 500):
            rows = self._session.execute(
                select(
                    RoleGrantRecord.identity_id, RoleGrantRecord.role, RoleGrantRecord.expires_at
                ).where(RoleGrantRecord.identity_id.in_(ids[start : start + 500]))
            )
            found.extend((row.identity_id, row.role, row.expires_at) for row in rows)
        return found


class MfaRepository:
    """MFA methods (IDN-07). Like the other repositories, it never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def existing_by_key(self, sources: set[str]) -> dict[tuple[str, str, str], Any]:
        """Stored methods of identities from these sources. The key is (identity, method, "")
        so that the importer shared with permissions and roles can use it."""
        rows = self._session.execute(
            select(MfaRecord.id, MfaRecord.identity_id, MfaRecord.method, MfaRecord.active)
            .join(IdentityRecord, IdentityRecord.id == MfaRecord.identity_id)
            .where(IdentityRecord.source.in_(sources))
        )
        return {(row.identity_id, row.method, ""): row for row in rows}

    def add_many(self, methods: list[MfaMethod]) -> None:
        if not methods:
            return
        now = datetime.now(UTC)
        rows = [
            {
                "id": x.id,
                "identity_id": x.identity_id,
                "method": x.method,
                "active": x.active,
                "synthetic": x.synthetic,
                "created_at": now,
                "updated_at": now,
            }
            for x in methods
        ]
        try:
            self._session.execute(insert(MfaRecord), rows)
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("This MFA method already exists for this identity") from None

    def update_many(self, methods: list[MfaMethod]) -> None:
        if not methods:
            return
        now = datetime.now(UTC)
        self._session.execute(
            update(MfaRecord),
            [{"id": x.id, "active": x.active, "updated_at": now} for x in methods],
        )

    def for_identity(self, identity_id: str) -> list[MfaMethod]:
        records = self._session.scalars(
            select(MfaRecord).where(MfaRecord.identity_id == identity_id).order_by(MfaRecord.method)
        )
        return [
            MfaMethod(
                id=r.id,
                identity_id=r.identity_id,
                method=r.method,
                active=r.active,
                synthetic=r.synthetic,
            )
            for r in records
        ]

    def all_with_identity(self, identity_ids: set[str] | None = None) -> Iterator[Any]:
        """Every method (or those of a few identities) with the fields of its identity that the
        analysis needs, grouped by identity. Rows, not models, for speed."""
        rows = self._session.execute(
            select(
                MfaRecord.identity_id,
                MfaRecord.method,
                MfaRecord.active,
                IdentityRecord.source,
                IdentityRecord.external_id,
                IdentityRecord.name,
                IdentityRecord.identity_class,
                IdentityRecord.enabled,
            )
            .join(IdentityRecord, IdentityRecord.id == MfaRecord.identity_id)
            .where(*_only(MfaRecord.identity_id, identity_ids))
            .order_by(MfaRecord.identity_id, MfaRecord.method)
            .execution_options(yield_per=10_000)
        )
        yield from rows


class _Rows:
    """Events that come from several queries, each of them once."""

    def __init__(self) -> None:
        self.rows: dict[str, tuple[str, DetectEvent]] = {}
        self.arrivals: dict[str, tuple[int, bool]] = {}

    def add(
        self, rows: list[tuple[str, DetectEvent]], arrivals: dict[str, tuple[int, bool]]
    ) -> None:
        self.rows.update((row[1].id, row) for row in rows)
        self.arrivals |= arrivals

    def in_order(self) -> list[tuple[str, DetectEvent]]:
        return sorted(self.rows.values(), key=lambda row: (row[1].ts, row[1].id))


def _of_kind(kind: Kind) -> ColumnElement[bool]:
    wanted: list[ColumnElement[bool]] = [
        getattr(EventRecord, name).in_(values) for name, values in kind.values
    ]
    if kind.action is not None:
        wanted.append(EventRecord.action == kind.action)
    wanted += [getattr(EventRecord, name).is_not(None) for name in kind.present]
    return and_(true(), *wanted)


class EventRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, event: Event) -> None:
        self.add_many([event])

    def add_many(self, events: list[Event]) -> None:
        organization_id = organization_for_insert(self._session)
        self._session.add_all([_event_record(event, organization_id) for event in events])
        _flush_or_conflict(self._session, "An event with this id already exists")

    def insert_new(self, events: list[Event], *, chunk: int = 2000) -> tuple[int, int]:
        """Save the events whose id is not stored yet. Returns (added, duplicates); an id repeated
        in the list counts as a duplicate. One bulk insert per chunk, not one object per event."""
        organization_id = organization_for_insert(self._session)
        unique = list({event.id: event for event in events}.values())
        known: set[str] = set()
        for start in range(0, len(unique), chunk):
            ids = [event.id for event in unique[start : start + chunk]]
            known.update(
                self._session.scalars(select(EventRecord.id).where(EventRecord.id.in_(ids)))
            )
        fresh = [event for event in unique if event.id not in known]
        for start in range(0, len(fresh), chunk):
            self._session.execute(
                insert(
                    cast(Table, EventRecord.__table__)
                ),  # the table, not the ORM class: no objects
                [_event_values(event, organization_id) for event in fresh[start : start + chunk]],
            )
        return len(fresh), len(events) - len(fresh)

    def has_actor(self, login: str) -> bool:
        """Does any event name this login (any case) as its actor?"""
        return (
            self._session.scalar(select(self._acted((login,), []).subquery().c.id).limit(1))
            is not None
        )

    def has_device(self, device: str) -> bool:
        return (
            self._session.scalar(
                select(EventRecord.id).where(func.lower(EventRecord.device_id) == device).limit(1)
            )
            is not None
        )

    def _in_an_organization(self, query: Select[str, datetime, str]) -> Select[str, datetime, str]:
        """Without a chosen organization: in all of them, by name, as the indexes need it."""
        if current_organization(self._session) is not None:
            return query
        return query.where(EventRecord.organization_id.in_(select(OrganizationRecord.id)))

    def _acted(
        self, logins: tuple[str, ...], period: list[ColumnElement[bool]]
    ) -> CompoundSelect[str, datetime, str]:
        """(id, ts, source type) of the events that name one of these logins as their actor, each
        event once. Two look-ups and not one OR, and always with an organization: that is what
        the indexes on (organization, login, time) can answer without reading every event."""

        def named(column: Any) -> Select[str, datetime, str]:
            query = select(EventRecord.id, EventRecord.ts, EventRecord.source_type).where(
                func.lower(column).in_(logins), *period
            )
            return self._in_an_organization(query)

        return union(named(EventRecord.actor_id), named(EventRecord.actor_name))

    def _about(
        self, kind: str, values: tuple[str, ...], period: list[ColumnElement[bool]]
    ) -> Select[str, datetime, str] | CompoundSelect[str, datetime, str]:
        """(id, ts, source type) of the events about an entity: its logins as actor, a device, or
        a source address."""
        if values and kind not in ("device", "ip"):
            return self._acted(values, period)
        if not values:
            condition: ColumnElement[bool] = false()
        elif kind == "device":
            condition = func.lower(EventRecord.device_id).in_(values)
        else:
            condition = EventRecord.src_ip.in_(values)
        query = select(EventRecord.id, EventRecord.ts, EventRecord.source_type)
        return self._in_an_organization(query.where(condition, *period))

    def timeline(
        self,
        kind: str,
        values: tuple[str, ...],
        *,
        since: datetime | None,
        until: datetime | None,
        sources: tuple[str, ...],
        newest_first: bool,
        offset: int,
        limit: int,
    ) -> tuple[list[EventRecord], int, dict[str, int]]:
        """One page of the events about an entity, in time order (ties by id, so a page never
        repeats or skips). Also the total and the count by source type, ignoring the source
        filter, so a screen can show what the filter would leave out."""
        period: list[ColumnElement[bool]] = []
        if since is not None:
            period.append(EventRecord.ts >= since)
        if until is not None:
            period.append(EventRecord.ts <= until)
        about = self._about(kind, values, period).subquery()
        counts = select(about.c.source_type, func.count()).group_by(about.c.source_type)
        by_source: dict[str, int] = {row[0]: row[1] for row in self._session.execute(counts)}
        total = sum(n for source, n in by_source.items() if not sources or source in sources)
        chosen = select(about.c.id, about.c.ts)
        if sources:
            chosen = chosen.where(about.c.source_type.in_(sources))

        def in_order(rows: Any) -> tuple[ColumnElement[Any], ColumnElement[Any]]:
            if newest_first:
                return rows.c.ts.desc(), rows.c.id.desc()
            return rows.c.ts, rows.c.id

        # A join and not "id in (...)": SQLite then looks each event up by its key.
        page = chosen.order_by(*in_order(about)).offset(offset).limit(limit).subquery()
        rows = self._session.scalars(
            select(EventRecord).join(page, page.c.id == EventRecord.id).order_by(*in_order(page))
        )
        return list(rows), total, by_source

    def for_detection(
        self, since: datetime, until: datetime, limit: int
    ) -> tuple[list[tuple[str, DetectEvent]], bool]:
        """Events in the period as (organization, event) for the rule engine, oldest first. Past
        `limit` the newest are kept and the flag says older ones were left out. For a run of rules
        see `for_rules`, which reads what they need."""
        found, _ = self._detect_events(
            [EventRecord.ts >= since, EventRecord.ts <= until], limit=limit + 1
        )
        return found[-limit:], len(found) > limit

    def for_rules(
        self,
        since: datetime,
        until: datetime,
        limit: int,
        needs: Needs,
        *,
        whole_period: bool = False,
    ) -> EventsRead:
        """The events of the period and the history before it that these rules need, never more
        than `limit`. All of them when they fit. Otherwise only the kinds that some rule asks
        about, each as far back as it is needed; when that is too much as well, the frequent kinds
        lose their oldest events. `whole_period`: everything in the period itself comes first."""
        spans = [*needs.by_action.values(), *needs.others.values()]
        earliest = since - max(spans, default=timedelta())
        if self._how_many([EventRecord.ts >= earliest, EventRecord.ts <= until], limit) <= limit:
            rows, arrivals = self._detect_events(
                [EventRecord.ts >= earliest, EventRecord.ts <= until]
            )
            return EventsRead(rows, arrivals)

        period = [EventRecord.ts >= since, EventRecord.ts <= until]
        before = [EventRecord.ts <= until]
        room = limit
        read = _Rows()
        fits = whole_period and self._how_many(period, limit) <= limit
        if fits:
            read.add(*self._detect_events(period))
            before = [EventRecord.ts < since]
            room -= len(read.rows)
        sizes, spans_of = self._sizes(since, before, needs)
        given = shares(sizes, room)
        starts = {kind: since - span for kind, span in spans_of.items()}
        for span in set(spans_of.values()):  # the kinds that fit, in one pass for each span
            together = [
                _of_kind(k) for k, n in sizes.items() if spans_of[k] == span and given[k] == n
            ]
            for n in range(0, len(together), 50):
                wanted = [EventRecord.ts >= since - span, *before, or_(*together[n : n + 50])]
                read.add(*self._detect_events(wanted))
        cut = [kind for kind, n in sizes.items() if given[kind] < n]
        for kind in cut:
            wanted = [EventRecord.ts >= starts[kind], *before, _of_kind(kind)]
            rows, arrivals = self._detect_events(wanted, limit=given[kind])
            read.add(rows, arrivals)
            # Others of the oldest moment may have been left out: whole from just after it.
            starts[kind] = rows[0][1].ts + timedelta(microseconds=1) if rows else until
        if whole_period and not fits:  # there is room for some that no rule names
            for row in reversed(self._detect_events(period, limit=limit)[0]):
                if len(read.rows) >= limit:
                    break
                read.rows.setdefault(row[1].id, row)
            read.arrivals |= self._arrivals_of(read.rows.keys() - read.arrivals.keys())
        used = {rule: needs.kinds_of(rule, starts) for rule in needs.rules}
        return EventsRead(
            read.in_order(),
            read.arrivals,
            left_out=True,
            period_cut=whole_period and not fits,
            cut=tuple(sorted(r for r, kinds in used.items() if any(k in cut for k in kinds))),
            starts={
                rule: max([since - needs.span_of(rule), *(starts[k] for k in kinds)])
                for rule, kinds in used.items()
            },
            first=self._first_times(earliest, until, needs.first),
        )

    def _how_many(self, where: list[ColumnElement[bool]], enough: int) -> int:
        """How many there are; it stops counting just past `enough`."""
        some = select(EventRecord.id).where(*where).limit(enough + 1).subquery()
        return self._session.scalar(select(func.count()).select_from(some)) or 0

    def _sizes(
        self, since: datetime, before: list[ColumnElement[bool]], needs: Needs
    ) -> tuple[dict[Kind, int], dict[Kind, timedelta]]:
        """How many events of each kind there are in the time some rule needs them for."""
        sizes: dict[Kind, int] = {}
        spans: dict[Kind, timedelta] = {}
        for span in sorted(set(needs.by_action.values())):
            for action, source_type, n in self._session.execute(
                select(EventRecord.action, EventRecord.source_type, func.count())
                .where(
                    EventRecord.ts >= since - span,
                    *before,
                    EventRecord.action.in_(needs.named(span)),
                )
                .group_by(EventRecord.action, EventRecord.source_type)
            ):
                if needs.back(action, source_type) == span:
                    kind = Kind(action, (("source_type", (source_type,)),))
                    sizes[kind], spans[kind] = n, span
        for kind, span in needs.others.items():
            sizes[kind] = (
                self._session.scalar(
                    select(func.count())
                    .select_from(EventRecord)
                    .where(EventRecord.ts >= since - span, *before, _of_kind(kind))
                )
                or 0
            )
            spans[kind] = span
        return sizes, spans

    def _first_times(
        self, since: datetime, until: datetime, fields: frozenset[str]
    ) -> dict[tuple[str, bool], dict[str, dict[str, datetime]]]:
        found: dict[tuple[str, bool], dict[str, dict[str, datetime]]] = {}
        for name in fields:
            column = getattr(EventRecord, FIRST_COLUMNS[name])
            for organization_id, synthetic, value, ts in self._session.execute(
                select(
                    EventRecord.organization_id,
                    EventRecord.synthetic,
                    column,
                    func.min(EventRecord.ts),
                )
                .where(EventRecord.ts >= since, EventRecord.ts <= until, column.is_not(None))
                .group_by(EventRecord.organization_id, EventRecord.synthetic, column)
            ):
                of = found.setdefault((organization_id, synthetic), {})
                of.setdefault(name, {})[value] = ts
        return found

    def _arrivals_of(self, event_ids: Collection[str]) -> dict[str, tuple[int, bool]]:
        row = event_arrival_column(self._session, EventRecord.seq)
        ids, found = list(event_ids), {}
        for n in range(0, len(ids), 500):
            for event_id, number, synthetic in self._session.execute(
                select(EventRecord.id, row, EventRecord.synthetic).where(
                    EventRecord.id.in_(ids[n : n + 500])
                )
            ):
                found[event_id] = (number, synthetic)
        return found

    def _detect_events(
        self, where: list[ColumnElement[bool]], *, limit: int | None = None
    ) -> tuple[list[tuple[str, DetectEvent]], dict[str, tuple[int, bool]]]:
        """(organization, event), oldest first, and for each event its place in the order of
        arrival and whether it is a generated one. With a limit, the newest."""
        arrival = event_arrival_column(self._session, EventRecord.seq)
        rows = self._session.execute(
            select(
                EventRecord.organization_id,
                EventRecord.id,
                EventRecord.ts,
                EventRecord.source_type,
                EventRecord.source_id,
                EventRecord.surface,
                EventRecord.actor_id,
                EventRecord.actor_name,
                EventRecord.actor_type,
                EventRecord.action,
                EventRecord.outcome,
                EventRecord.target_type,
                EventRecord.target_id,
                EventRecord.src_ip,
                EventRecord.device_id,
                EventRecord.session_id,
                EventRecord.geo,
                EventRecord.attributes,
                EventRecord.synthetic,
                arrival.label("arrival"),
            )
            .where(*where)
            .order_by(EventRecord.ts.desc(), EventRecord.id.desc())
            .limit(limit)
        ).all()
        found = [
            (
                row.organization_id,
                DetectEvent(
                    id=row.id,
                    ts=row.ts,
                    source_type=row.source_type,
                    source_id=row.source_id,
                    surface=row.surface,
                    actor_id=row.actor_id,
                    actor_name=row.actor_name,
                    actor_type=row.actor_type,
                    action=row.action,
                    outcome=row.outcome,
                    target_type=row.target_type,
                    target_id=row.target_id,
                    src_ip=row.src_ip,
                    device_id=row.device_id,
                    session_id=row.session_id,
                    country=(row.geo or {}).get("country"),
                    city=(row.geo or {}).get("city"),
                    attributes=row.attributes or {},
                ),
            )
            for row in reversed(rows)
        ]
        return found, {row.id: (row.arrival, row.synthetic) for row in rows}

    def get(self, event_id: str) -> Event | None:
        record = self._session.get(EventRecord, event_id)
        return None if record is None else _event_from(record)

    def list_for_actor(self, actor_id: str, *, limit: int = 1000) -> list[Event]:
        records = self._session.scalars(
            select(EventRecord)
            .where(EventRecord.actor_id == actor_id)
            .order_by(EventRecord.ts, EventRecord.id)
            .limit(limit)
        )
        return [_event_from(record) for record in records]

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(EventRecord)) or 0

    @staticmethod
    def _interactive(since: datetime, until: datetime) -> list[ColumnElement[bool]]:
        """Successful person-type sign-ins that name a device, inside the period (IDN-08)."""
        return [
            EventRecord.action.in_(tuple(sorted(INTERACTIVE_ACTIONS))),
            EventRecord.outcome == "success",
            EventRecord.device_id.is_not(None),
            EventRecord.device_id != "",
            EventRecord.actor_type.not_in(tuple(sorted(EXEMPT_CLASSES))),
            EventRecord.ts >= since,
            EventRecord.ts <= until,
        ]

    def actors_with_interactive_logins(
        self, since: datetime, until: datetime
    ) -> set[tuple[str, str]]:
        """(organization, actor) pairs: the same login in two organizations is two actors."""
        rows = self._session.execute(
            select(EventRecord.organization_id, EventRecord.actor_id)
            .where(*self._interactive(since, until))
            .distinct()
        )
        return {(row[0], row[1]) for row in rows}

    def actors_on_many_devices(
        self, since: datetime, until: datetime, minimum: int
    ) -> list[tuple[str, str]]:
        """Actors with at least `minimum` different devices over the whole period: a necessary
        condition for any shorter window, so only these need their events read."""
        rows = self._session.execute(
            select(EventRecord.organization_id, EventRecord.actor_id)
            .where(*self._interactive(since, until))
            .group_by(EventRecord.organization_id, EventRecord.actor_id)
            .having(func.count(EventRecord.device_id.distinct()) >= minimum)
        )
        return [(row[0], row[1]) for row in rows]

    def interactive_logins(
        self, actors: list[tuple[str, str]], since: datetime, until: datetime
    ) -> dict[tuple[str, str], list[tuple[datetime, str]]]:
        """Each (organization, actor)'s (time, device) sign-ins in time order."""
        wanted = set(actors)
        logins = sorted({actor_id for _org, actor_id in actors})
        found: dict[tuple[str, str], list[tuple[datetime, str]]] = {}
        for start in range(0, len(logins), 500):
            rows = self._session.execute(
                select(
                    EventRecord.organization_id,
                    EventRecord.actor_id,
                    EventRecord.ts,
                    EventRecord.device_id,
                )
                .where(
                    EventRecord.actor_id.in_(logins[start : start + 500]),
                    *self._interactive(since, until),
                )
                .order_by(EventRecord.organization_id, EventRecord.actor_id, EventRecord.ts)
            )
            for org, actor_id, ts, device_id in rows:
                if device_id is not None and (org, actor_id) in wanted:
                    found.setdefault((org, actor_id), []).append((ts, device_id))
        return found


class ImportRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def add(self, report: ImportReport) -> None:
        self._session.add(
            ImportRecord(
                **report.model_dump(mode="python"),
                organization_id=organization_for_insert(self._session),
            )
        )
        self._session.flush()

    def get(self, import_id: str) -> ImportReport | None:
        record = self._session.get(ImportRecord, import_id)
        if record is None:
            return None
        return ImportReport.model_validate(
            {c.name: getattr(record, c.name) for c in ImportRecord.__table__.columns}
        )


class HrRepository:
    """The HR roster (IDN-12). Like the other repositories, it never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def existing_by_employee(self) -> dict[str, Any]:
        """Stored people of the organization an import goes to, by employee id."""
        rows = self._session.execute(
            select(HrRecord).where(
                HrRecord.organization_id == organization_for_insert(self._session)
            )
        )
        return {r.employee_id: r for r in rows.scalars()}

    def add_many(self, people: list[dict[str, Any]], *, synthetic: bool = False) -> None:
        if not people:
            return
        now = datetime.now(UTC)
        organization = organization_for_insert(self._session)
        rows = [
            {
                "id": str(uuid4()),
                "organization_id": organization,
                "employee_id": p["employee_id"],
                "name": p["name"],
                "email": p.get("email"),
                "login": p.get("login"),
                "status": p.get("status", "active"),
                "start_date": p.get("start_date"),
                "end_date": p.get("end_date"),
                "department": p.get("department"),
                "synthetic": synthetic,
                "created_at": now,
                "updated_at": now,
            }
            for p in people
        ]
        try:
            self._session.execute(insert(HrRecord), rows)
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("This employee id is already on the roster") from None

    def update_many(self, changes: list[tuple[str, dict[str, Any]]]) -> None:
        """Each change is (record id, the fields that changed)."""
        now = datetime.now(UTC)
        for record_id, fields in changes:
            self._session.execute(
                update(HrRecord).where(HrRecord.id == record_id).values(**fields, updated_at=now)
            )

    def all(self) -> list[Any]:
        """Every person in scope, with the organization, for matching."""
        return list(
            self._session.execute(
                select(
                    HrRecord.organization_id,
                    HrRecord.employee_id,
                    HrRecord.status,
                    HrRecord.end_date,
                    HrRecord.email,
                    HrRecord.login,
                    HrRecord.department,
                )
            )
        )

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(HrRecord)) or 0

    def delete_all(self) -> int:
        return self._rowcount(delete(HrRecord))

    def delete_synthetic(self) -> int:
        return self._rowcount(delete(HrRecord).where(HrRecord.synthetic.is_(True)))

    def _rowcount(self, statement: Any) -> int:
        result = self._session.execute(statement)
        return int(getattr(result, "rowcount", 0) or 0)


class IntegrationRepository:
    """The inventory of apps, OAuth grants and API keys (TRM-01). Never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def existing_by_key(self) -> dict[tuple[str, str], Any]:
        """Stored integrations of the organization an import goes to, by (source, external_id)."""
        rows = self._session.execute(
            select(IntegrationRecord).where(
                IntegrationRecord.organization_id == organization_for_insert(self._session)
            )
        )
        return {(r.source, r.external_id): r for r in rows.scalars()}

    def add_many(self, items: list[dict[str, Any]], *, synthetic: bool = False) -> None:
        if not items:
            return
        now = datetime.now(UTC)
        organization = organization_for_insert(self._session)
        rows = [
            {
                "id": str(uuid4()),
                "organization_id": organization,
                "source": i["source"],
                "external_id": i["external_id"],
                "vendor": i["vendor"],
                "name": i["name"],
                "kind": i.get("kind", "other"),
                "owner": i.get("owner"),
                "granted_by": i.get("granted_by"),
                "granted_at": i.get("granted_at"),
                "last_used": i.get("last_used"),
                "usage_known": i.get("usage_known", False),
                "enabled": i.get("enabled", True),
                "scopes": list(i.get("scopes", [])),
                "used_scopes": i.get("used_scopes"),
                "users": list(i.get("users", [])),
                "can_create": list(i.get("can_create", [])),
                "synthetic": synthetic,
                "created_at": now,
                "updated_at": now,
            }
            for i in items
        ]
        try:
            self._session.execute(insert(IntegrationRecord), rows)
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("This integration already exists") from None

    def update_many(self, changes: list[tuple[str, dict[str, Any]]]) -> None:
        """Each change is (record id, the fields that changed)."""
        now = datetime.now(UTC)
        for record_id, fields in changes:
            self._session.execute(
                update(IntegrationRecord)
                .where(IntegrationRecord.id == record_id)
                .values(**fields, updated_at=now)
            )

    def all(self) -> list[Any]:
        return list(self._session.execute(select(IntegrationRecord)).scalars())

    def get(self, integration_id: str) -> Any | None:
        return self._session.get(IntegrationRecord, integration_id)

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(IntegrationRecord)) or 0

    def delete(self, source: str | None = None) -> int:
        statement = delete(IntegrationRecord)
        if source is not None:
            statement = statement.where(IntegrationRecord.source == source)
        return self._rowcount(statement)

    def delete_synthetic(self) -> int:
        return self._rowcount(
            delete(IntegrationRecord).where(IntegrationRecord.synthetic.is_(True))
        )

    def _rowcount(self, statement: Any) -> int:
        result = self._session.execute(statement)
        return int(getattr(result, "rowcount", 0) or 0)


class LinkRepository:
    """The extra edges of the privilege graph (IDN-10). Like the others, it never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def existing_keys(self) -> set[tuple[str, str, str, str, str]]:
        """(kind, from_type, from_key, to_key) of the edges of the organization an import goes
        to, as a 5-tuple with the organization first."""
        organization = organization_for_insert(self._session)
        rows = self._session.execute(
            select(
                AccessLinkRecord.organization_id,
                AccessLinkRecord.kind,
                AccessLinkRecord.from_type,
                AccessLinkRecord.from_key,
                AccessLinkRecord.to_key,
            ).where(AccessLinkRecord.organization_id == organization)
        )
        return {(r[0], r[1], r[2], r[3], r[4]) for r in rows}

    def add_many(self, links: list[dict[str, Any]], *, synthetic: bool = False) -> None:
        if not links:
            return
        now = datetime.now(UTC)
        organization = organization_for_insert(self._session)
        rows = [
            {
                "id": str(uuid4()),
                "organization_id": organization,
                "kind": x["kind"],
                "from_type": x["from_type"],
                "identity_id": x.get("identity_id"),
                "from_key": x["from_key"],
                "from_ref": x["from_ref"],
                "to_key": x["to_key"],
                "to_ref": x["to_ref"],
                "synthetic": synthetic,
                "created_at": now,
                "updated_at": now,
            }
            for x in links
        ]
        try:
            self._session.execute(insert(AccessLinkRecord), rows)
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("This access link already exists") from None

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(AccessLinkRecord)) or 0

    def delete_synthetic(self) -> int:
        result = self._session.execute(
            delete(AccessLinkRecord).where(AccessLinkRecord.synthetic.is_(True))
        )
        return int(getattr(result, "rowcount", 0) or 0)


class PathRepository:
    """What the privilege graph is built from, as light rows (IDN-10)."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def identities(self) -> list[Any]:
        return list(
            self._session.execute(
                select(
                    IdentityRecord.id,
                    IdentityRecord.organization_id,
                    IdentityRecord.source,
                    IdentityRecord.external_id,
                    IdentityRecord.name,
                    IdentityRecord.enabled,
                    IdentityRecord.identity_class,
                )
            ).all()
        )

    def roles(self) -> list[Any]:
        """(identity_id, role, expires_at) of every role grant."""
        return list(
            self._session.execute(
                select(
                    RoleGrantRecord.identity_id, RoleGrantRecord.role, RoleGrantRecord.expires_at
                )
            ).all()
        )

    def permissions(self) -> list[Any]:
        """(identity_id, permission) of every permission, once each."""
        return list(
            self._session.execute(
                select(
                    PermissionGrantRecord.identity_id, PermissionGrantRecord.permission
                ).distinct()
            ).all()
        )

    def links(self) -> list[Any]:
        return list(self._session.execute(select(AccessLinkRecord)).scalars())


class PurgeRepository:
    """Datasets (a real source tag, or all generated data) and their deletion (FND-11)."""

    def __init__(self, session: Session) -> None:
        self._session = session
        self.live_changes_left: list[LiveChangesLeft] = []  # by the last delete_dataset

    def datasets(self) -> list[DatasetSummary]:
        """Every dataset held: real ones by source tag, then the generated one if present."""

        def grouped(column: Any, model: Any, synthetic: bool) -> dict[str | None, int]:
            rows = self._session.execute(
                select(column, func.count()).where(model.synthetic.is_(synthetic)).group_by(column)
            )
            return {row[0]: row[1] for row in rows}

        identities = grouped(IdentityRecord.source, IdentityRecord, False)
        imports = grouped(ImportRecord.source, ImportRecord, False)
        imports.pop(None, None)  # imports of our own generic layout do not name one source
        real_events = grouped(EventRecord.source_id, EventRecord, False)
        items = [
            DatasetSummary(
                kind="real",
                source=source,
                identities=identities.get(source, 0),
                imports=imports.get(source, 0),
                events=real_events.get(source, 0),
            )
            for source in sorted({*identities, *imports, *real_events}, key=str)
        ]
        fake_identities = sum(grouped(IdentityRecord.source, IdentityRecord, True).values())
        fake_events = sum(grouped(EventRecord.source_type, EventRecord, True).values())
        fake_imports = sum(grouped(ImportRecord.source, ImportRecord, True).values())
        if fake_identities or fake_events or fake_imports:
            items.append(
                DatasetSummary(
                    kind="synthetic",
                    source=None,
                    identities=fake_identities,
                    imports=fake_imports,
                    events=fake_events,
                )
            )
        return items

    def delete_dataset(
        self, kind: Literal["real", "synthetic"], source: str | None
    ) -> tuple[int, int, int]:
        """Delete a dataset. Returns (identities, imports, events) deleted; the caller commits."""
        # Loaded here, not at the top: these modules use the repositories in this file.
        from trustgrid.db.elevation_repository import ElevationRepository
        from trustgrid.db.exposure_repository import InfrastructureRepository, PeopleRepository
        from trustgrid.db.incident_repository import IncidentRepository
        from trustgrid.db.response_repository import ResponseRepository
        from trustgrid.db.supply_repository import SupplyRepository
        from trustgrid.db.verification_repository import VerificationRepository

        synthetic = kind == "synthetic"
        identity_filter: list[ColumnElement[bool]] = [IdentityRecord.synthetic.is_(synthetic)]
        import_filter: list[ColumnElement[bool]] = [ImportRecord.synthetic.is_(synthetic)]
        if not synthetic:
            identity_filter.append(IdentityRecord.source == source)
            import_filter.append(ImportRecord.source == source)
        event_filter: list[ColumnElement[bool]] = [EventRecord.synthetic.is_(synthetic)]
        quarantine_filter: list[ColumnElement[bool]] = [QuarantineRecord.synthetic.is_(synthetic)]
        if not synthetic:  # logs sent in (TEL-02) are named by the source they were sent as
            event_filter.append(EventRecord.source_id == source)
            quarantine_filter.append(QuarantineRecord.source_id == source)
        events = self._rowcount(delete(EventRecord).where(*event_filter))
        self._rowcount(delete(QuarantineRecord).where(*quarantine_filter))
        # Both look up the identities they were about, so they go first.
        ElevationRepository(self._session).purge(synthetic=synthetic, source=source)
        VerificationRepository(self._session).purge(synthetic=synthetic, source=source)
        identities = self._rowcount(delete(IdentityRecord).where(*identity_filter))
        imports = self._rowcount(delete(ImportRecord).where(*import_filter))
        # Before the incidents: it finds the runs through their alerts.
        self.live_changes_left = ResponseRepository(self._session).purge(
            synthetic=synthetic, source=source
        )
        IncidentRepository(self._session).purge(synthetic=synthetic, source=source)
        SupplyRepository(self._session).purge(synthetic=synthetic, source=source)
        InfrastructureRepository(self._session).purge(synthetic=synthetic, source=source)
        PeopleRepository(self._session).purge(synthetic=synthetic, source=source)
        if synthetic:
            HrRepository(self._session).delete_synthetic()  # generated roster, no source to name
            LinkRepository(self._session).delete_synthetic()  # and generated group links
            IntegrationRepository(self._session).delete_synthetic()  # and generated integrations
            self._rowcount(  # and what the demo put on the reference lists
                delete(ReferenceEntryRecord).where(ReferenceEntryRecord.synthetic.is_(True))
            )
            mine = select(CollectorRecord.id).where(CollectorRecord.synthetic.is_(True))
            self._rowcount(
                delete(CollectorRunRecord).where(CollectorRunRecord.collector_id.in_(mine))
            )
            self._rowcount(delete(CollectorRecord).where(CollectorRecord.synthetic.is_(True)))
        return identities, imports, events

    def record(
        self,
        *,
        kind: Literal["real", "synthetic"],
        source: str | None,
        counts: tuple[int, int, int],
        purged_by: str,
    ) -> PurgeResult:
        now = datetime.now(UTC)
        record = DatasetPurgeRecord(
            id=str(uuid4()),
            organization_id=organization_for_insert(self._session),
            kind=kind,
            source=source,
            identities_deleted=counts[0],
            imports_deleted=counts[1],
            events_deleted=counts[2],
            purged_by=purged_by,
            purged_at=now,
        )
        self._session.add(record)
        self._session.flush()
        return PurgeResult(
            purge_id=record.id,
            kind=kind,
            source=source,
            identities_deleted=counts[0],
            imports_deleted=counts[1],
            events_deleted=counts[2],
            purged_at=now,
            live_changes_left=self.live_changes_left,
        )

    def scrub(self) -> None:
        """Fold the write-ahead log into the database file and empty it, so deleted values are not
        left behind there (db/scrub.py). Call after the purge is committed. While somebody still
        reads an older state it cannot be done; it is then done later."""
        scrub(self._session.get_bind().engine)

    def _rowcount(self, statement: Any) -> int:
        return int(self._session.execute(statement).rowcount)  # type: ignore[attr-defined]


class QuarantineRepository:
    """Records that were not turned into events (TEL-02). Never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(QuarantineRecord)) or 0

    def recent_records(self, source_id: str, since: datetime) -> set[str]:
        """The originals quarantined for this source since then, as sorted JSON to compare."""
        rows = self._session.scalars(
            select(QuarantineRecord.record).where(
                QuarantineRecord.source_id == source_id,
                QuarantineRecord.quarantined_at >= since,
                QuarantineRecord.record.is_not(None),
            )
        )
        return {json.dumps(row, sort_keys=True, default=str) for row in rows}

    def add_many(self, entries: list[QuarantineEntry]) -> None:
        if not entries:
            return
        organization_id = organization_for_insert(self._session)
        self._session.execute(
            insert(QuarantineRecord),
            [
                {
                    "id": entry.id,
                    "organization_id": organization_id,
                    "quarantined_at": entry.quarantined_at,
                    "parser": entry.parser,
                    "source_id": entry.source_id,
                    "line": entry.line,
                    "reason": entry.reason,
                    "field": entry.field,
                    "record": entry.record,
                    "synthetic": entry.synthetic,
                }
                for entry in entries
            ],
        )

    def search(
        self,
        *,
        source_id: str | None = None,
        reason: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> tuple[list[QuarantineEntry], int]:
        conditions: list[ColumnElement[bool]] = []
        if source_id:
            conditions.append(QuarantineRecord.source_id == source_id)
        if reason:
            conditions.append(QuarantineRecord.reason == reason)
        total = (
            self._session.scalar(
                select(func.count()).select_from(QuarantineRecord).where(*conditions)
            )
            or 0
        )
        rows = self._session.scalars(
            select(QuarantineRecord)
            .where(*conditions)
            .order_by(QuarantineRecord.quarantined_at.desc(), QuarantineRecord.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        return [
            QuarantineEntry(
                id=row.id,
                quarantined_at=row.quarantined_at,
                parser=row.parser,
                source_id=row.source_id,
                line=row.line,
                reason=row.reason,
                field=row.field,
                record=row.record,
                synthetic=row.synthetic,
            )
            for row in rows
        ], total

    def reason_counts(self) -> dict[str, int]:
        rows = self._session.execute(
            select(QuarantineRecord.reason, func.count()).group_by(QuarantineRecord.reason)
        )
        return {row[0]: row[1] for row in rows}


class CredentialRepository:
    """Credentials (IDN-06). Like the other repositories, it never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    @staticmethod
    def _values(credential: Credential) -> dict[str, Any]:
        return {
            "type": credential.type,
            "issued_at": credential.issued_at,
            "last_used": credential.last_used,
            "usage_known": credential.usage_known,
            "active": credential.active,
            "fingerprint": credential.fingerprint,
            "environment": credential.environment,
            "synthetic": credential.synthetic,
        }

    def existing_by_key(self, sources: set[str]) -> dict[tuple[str, str, str], Any]:
        """Stored credentials of identities from these sources. The key is (identity,
        credential id, "") so that the importer shared with permissions and roles can use it."""
        rows = self._session.execute(
            select(
                CredentialRecord.id,
                CredentialRecord.identity_id,
                CredentialRecord.credential_id,
                CredentialRecord.type,
                CredentialRecord.issued_at,
                CredentialRecord.last_used,
                CredentialRecord.usage_known,
                CredentialRecord.active,
                CredentialRecord.fingerprint,
                CredentialRecord.environment,
            )
            .join(IdentityRecord, IdentityRecord.id == CredentialRecord.identity_id)
            .where(IdentityRecord.source.in_(sources))
        )
        return {(row.identity_id, row.credential_id, ""): row for row in rows}

    def add_many(self, credentials: list[Credential]) -> None:
        if not credentials:
            return
        now = datetime.now(UTC)
        rows = [
            {
                "id": c.id,
                "identity_id": c.identity_id,
                "credential_id": c.credential_id,
                **self._values(c),
                "created_at": now,
                "updated_at": now,
            }
            for c in credentials
        ]
        try:
            self._session.execute(insert(CredentialRecord), rows)
        except IntegrityError:
            self._session.rollback()
            raise ConflictError("A credential already exists for this identity") from None

    def update_many(self, credentials: list[Credential]) -> None:
        if not credentials:
            return
        now = datetime.now(UTC)
        self._session.execute(
            update(CredentialRecord),
            [{"id": c.id, **self._values(c), "updated_at": now} for c in credentials],
        )

    def for_identity(self, identity_id: str) -> list[Credential]:
        records = self._session.scalars(
            select(CredentialRecord)
            .where(CredentialRecord.identity_id == identity_id)
            .order_by(CredentialRecord.credential_id)
        )
        return [
            Credential(
                id=r.id,
                identity_id=r.identity_id,
                credential_id=r.credential_id,
                type=r.type,
                issued_at=r.issued_at,
                last_used=r.last_used,
                usage_known=r.usage_known,
                active=r.active,
                fingerprint=r.fingerprint,
                environment=r.environment,
                synthetic=r.synthetic,
            )
            for r in records
        ]

    def with_fingerprint(self) -> list[Any]:
        """Every credential that has a fingerprint, with its identity, for finding reuse."""
        return list(
            self._session.execute(
                select(
                    CredentialRecord.identity_id,
                    CredentialRecord.credential_id,
                    CredentialRecord.type,
                    CredentialRecord.active,
                    CredentialRecord.fingerprint,
                    CredentialRecord.environment,
                    IdentityRecord.organization_id,
                    IdentityRecord.source,
                    IdentityRecord.external_id,
                    IdentityRecord.name,
                    IdentityRecord.enabled,
                )
                .join(IdentityRecord, IdentityRecord.id == CredentialRecord.identity_id)
                .where(CredentialRecord.fingerprint.is_not(None))
            )
        )

    def count(self) -> int:
        return self._session.scalar(select(func.count()).select_from(CredentialRecord)) or 0

    def all_with_identity(self, identity_ids: set[str] | None = None) -> Iterator[Any]:
        """Every credential (or those of a few identities) with the fields of its identity that the
        analysis needs, grouped by identity. Rows, not models, for speed; see
        IdentityRepository.attributes_for for the source attributes."""
        rows = self._session.execute(
            select(
                CredentialRecord.identity_id,
                CredentialRecord.credential_id,
                CredentialRecord.type,
                CredentialRecord.issued_at,
                CredentialRecord.last_used,
                CredentialRecord.usage_known,
                CredentialRecord.active,
                IdentityRecord.source,
                IdentityRecord.external_id,
                IdentityRecord.name,
                IdentityRecord.enabled,
            )
            .join(IdentityRecord, IdentityRecord.id == CredentialRecord.identity_id)
            .where(*_only(CredentialRecord.identity_id, identity_ids))
            .order_by(CredentialRecord.identity_id, CredentialRecord.credential_id)
            .execution_options(yield_per=10_000)
        )
        yield from rows


class CorrelationDecisionRepository:
    """What analysts decided about pairs of accounts (IDN-09). Like the others, it never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def all(self) -> list[tuple[str, str, str]]:
        """(identity_a, identity_b, decision) of every decision in scope."""
        rows = self._session.execute(
            select(
                CorrelationDecisionRecord.identity_a,
                CorrelationDecisionRecord.identity_b,
                CorrelationDecisionRecord.decision,
            )
        )
        return [(a, b, d) for a, b, d in rows]

    def save(
        self,
        pairs: list[tuple[str, str]],
        decision: str,
        *,
        organization_id: str,
        user_id: str | None,
    ) -> int:
        """Record `decision` for each pair (ordered a < b here), replacing an earlier one."""
        now = datetime.now(UTC)
        for a, b in pairs:
            a, b = (a, b) if a < b else (b, a)
            record = self._session.scalar(
                select(CorrelationDecisionRecord).where(
                    CorrelationDecisionRecord.identity_a == a,
                    CorrelationDecisionRecord.identity_b == b,
                )
            )
            if record is None:
                self._session.add(
                    CorrelationDecisionRecord(
                        id=str(uuid4()),
                        organization_id=organization_id,
                        identity_a=a,
                        identity_b=b,
                        decision=decision,
                        decided_by=user_id,
                        decided_at=now,
                    )
                )
            else:
                record.decision = decision
                record.decided_by = user_id
                record.decided_at = now
        self._session.flush()
        return len(pairs)

    def forget(self, pairs: list[tuple[str, str]]) -> int:
        """Take back the decision about each pair. Returns how many there were."""
        removed = 0
        for a, b in pairs:
            a, b = (a, b) if a < b else (b, a)
            record = self._session.scalar(
                select(CorrelationDecisionRecord).where(
                    CorrelationDecisionRecord.identity_a == a,
                    CorrelationDecisionRecord.identity_b == b,
                )
            )
            if record is not None:
                self._session.delete(record)
                removed += 1
        self._session.flush()
        return removed
