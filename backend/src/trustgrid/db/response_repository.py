"""Persistence for playbook runs, their steps and the simulated targets (RSP-01 to RSP-04). It never
commits.

Several people and a worker act on a run at once, so every change of a run's status names the
status it must have now, and says whether it was the one that changed it.
"""

import re
from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast
from uuid import uuid4

from sqlalchemy import (
    CursorResult,
    String,
    and_,
    delete,
    false,
    func,
    insert,
    null,
    or_,
    select,
    update,
)
from sqlalchemy import cast as sql_cast
from sqlalchemy.orm import Session
from sqlalchemy.sql import ColumnElement
from sqlalchemy.sql.schema import Table

from trustgrid.db.models import (
    AlertRecord,
    CredentialRecord,
    EventRecord,
    IdentityRecord,
    IncidentActivityRecord,
    IncidentEvidenceRecord,
    IncidentRecord,
    InfraAssetRecord,
    IntegrationRecord,
    LiveConnectionRecord,
    OrganizationRecord,
    UserRecord,
)
from trustgrid.db.models import PlaybookRunRecord as Run
from trustgrid.db.models import RunActionRecord as Action
from trustgrid.db.models import SimulatedTargetRecord as Target
from trustgrid.schemas.dataset import LiveChangesLeft
from trustgrid.schemas.user import Role

OVER = ("done", "failed", "rolled_back")  # something of such a run may be left to undo
_CHUNK = 400  # values in one IN list
_LIKES = 40  # texts looked for in every identity
_ERASED = "Erased: this held data of a source that was purged"
_DATA_DELETED = "The data this was about was deleted"
_OPEN = ("waiting_approval", "running")
UNDOABLE = (
    or_(
        Action.status == "done",
        and_(
            Action.status == "no_change",
            Action.after["_rely"]["owner"]["run_id"].as_string().is_not(None),
        ),
        # On a real system: nobody knows whether it was done, so undoing looks first (RSP-10).
        and_(
            Action.status == "timed_out",
            Action.after["_live"]["id"].as_string().is_not(None),
        ),
    ),
    Action.reversible.is_(True), Action.rollback != "done",
    Action.target.is_not(None),  # erased with the source it came from: nobody knows any more
)  # fmt: skip


def run_reference(number: int) -> str:
    return f"RUN-{number:04d}"


def _chunks(values: Iterable[str]) -> Iterable[list[str]]:
    found = list(dict.fromkeys(values))
    for start in range(0, len(found), _CHUNK):
        yield found[start : start + _CHUNK]


def _like(text: str) -> str:
    return re.sub(r"([\\%_])", r"\\\1", text)


@dataclass(frozen=True)
class RunRow:
    run: Run
    incident_number: int | None
    undoable: bool  # a step of it changed something that can still be put back


@dataclass(frozen=True)
class RunPage:
    items: list[RunRow]
    total: int
    by_status: dict[str, int]


class ResponseRepository:
    def __init__(self, session: Session) -> None:
        self._session = session
        self.live_changes_left: list[LiveChangesLeft] = []  # see `forget`

    # The incident a playbook looks at -----------------------------------------------------------
    def alert_rules(self, incident_id: str) -> list[str]:
        return sorted(
            self._session.scalars(
                select(AlertRecord.rule_id)
                .where(AlertRecord.incident_id == incident_id, AlertRecord.status != "dismissed")
                .distinct()
            )
        )

    def alerts(self, incident_id: str, most: int) -> list[AlertRecord]:
        """Its alerts that nobody dismissed: the most urgent first, then the oldest. An id is made
        up at random, so it decides only between two about the same."""
        return list(
            self._session.scalars(
                select(AlertRecord)
                .where(AlertRecord.incident_id == incident_id, AlertRecord.status != "dismissed")
                .order_by(
                    AlertRecord.priority.desc(),
                    AlertRecord.fired_at,
                    AlertRecord.rule_id,
                    AlertRecord.entity,
                    AlertRecord.id,
                )
                .limit(most)
                .execution_options(populate_existing=True)
            )
        )

    def is_noted(self, incident_id: str, text: str) -> bool:
        """Whether the incident's story says exactly this already."""
        found = select(IncidentActivityRecord.id).where(
            IncidentActivityRecord.incident_id == incident_id, IncidentActivityRecord.text == text
        )
        return self._session.scalar(found.limit(1)) is not None

    def events(self, event_ids: Iterable[str], organization_id: str) -> dict[str, Any]:
        """What the resolver reads of these events, by id."""
        found: dict[str, Any] = {}
        for ids in _chunks(event_ids):
            for row in self._session.execute(
                select(
                    EventRecord.id, EventRecord.actor_id, EventRecord.actor_name,
                    EventRecord.action, EventRecord.outcome, EventRecord.target_id,
                    EventRecord.src_ip, EventRecord.device_id, EventRecord.session_id,
                    EventRecord.attributes, EventRecord.source_id,
                ).where(EventRecord.id.in_(ids), EventRecord.organization_id == organization_id)
            ):  # fmt: skip
                found[row.id] = row
        return found

    def identities_like(
        self, organization_id: str, parts: Collection[str], ids: Iterable[str]
    ) -> list[IdentityRecord]:
        """Every identity with one of these texts somewhere in its login, its name or what its
        source said about it, and those with these ids. More than are meant: the caller compares
        the names. A letter that can be stored in several ways stands for anything."""
        mine = IdentityRecord.organization_id == organization_id
        found: dict[str, IdentityRecord] = {}
        for some in _chunks(ids):
            for row in self._session.scalars(
                select(IdentityRecord).where(mine, IdentityRecord.id.in_(some))
            ):
                found[row.id] = row
        columns = (
            IdentityRecord.external_id, IdentityRecord.name,
            sql_cast(IdentityRecord.raw_attributes, String),
        )  # fmt: skip
        texts = {re.sub(r"[^a-z0-9.@-]+", "%", part) for part in parts}
        statement = select(IdentityRecord).where(mine)
        if len(texts) <= _LIKES:  # for more than that, reading them all is quicker
            statement = statement.where(
                or_(
                    false(), *(func.lower(c).like(f"%{t}%") for t in sorted(texts) for c in columns)
                )
            )
        for row in self._session.scalars(statement):
            found[row.id] = row
        return list(found.values())

    def logins_of(
        self, identity_ids: Iterable[str], *, real_only: bool = False
    ) -> dict[str, tuple[str, str]]:
        """By identity: the source it is from, and its login there. `real_only`: none that was
        made up for the demo."""
        found: dict[str, tuple[str, str]] = {}
        wanted = [IdentityRecord.synthetic.is_(False)] if real_only else []
        for ids in _chunks(identity_ids):
            for row in self._session.execute(
                select(IdentityRecord.id, IdentityRecord.source, IdentityRecord.external_id).where(
                    IdentityRecord.id.in_(ids), *wanted
                )
            ):
                found[row[0]] = row[1], row[2]
        return found

    def administrators(self, organization_id: str) -> set[str]:
        """The emails of those who run TRUSTGRID, or this organization in it."""
        return set(
            self._session.scalars(
                select(UserRecord.email).where(
                    UserRecord.is_active.is_(True),
                    or_(
                        UserRecord.role == Role.ADMIN.value,
                        and_(
                            UserRecord.role == Role.ENTERPRISE.value,
                            UserRecord.organization_id == organization_id,
                        ),
                    ),
                )
            )
        )

    def user(self, email: str) -> UserRecord | None:
        return self._session.scalars(select(UserRecord).where(UserRecord.email == email)).first()

    # Simulated targets --------------------------------------------------------------------------
    def target(self, organization_id: str, kind: str, ref: str) -> Target | None:
        """As it is stored now."""
        return self._session.scalars(
            select(Target)
            .where(Target.organization_id == organization_id, Target.kind == kind,
                   Target.ref == ref)
            .execution_options(populate_existing=True)
        ).first()  # fmt: skip

    def _targets(self, organization_id: str, kind: str, which: ColumnElement[bool]) -> list[Target]:
        return list(
            self._session.scalars(
                select(Target)
                .where(Target.organization_id == organization_id, Target.kind == kind, which)
                .order_by(Target.ref)
                .execution_options(populate_existing=True)
            )
        )

    def targets_named(self, organization_id: str, kind: str, refs: Iterable[str]) -> list[Target]:
        """Those with one of these names, in any letter case."""
        return [
            target
            for some in _chunks(refs)
            for target in self._targets(organization_id, kind, _is_one_of(Target.ref, some))
        ]

    def targets_where(
        self, organization_id: str, kind: str, field: str, values: Iterable[str]
    ) -> list[Target]:
        """Those whose state has one of these values, such as the keys of an account."""
        column = Target.state[field].as_string()
        return [
            target
            for some in _chunks(values)
            for target in self._targets(organization_id, kind, _is_one_of(column, some))
        ]

    def accounts_like(self, organization_id: str, name: str) -> list[Target]:
        """Accounts with this login in some domain: name@domain or DOMAIN\\name."""
        return self._targets(organization_id, "account", _in_a_domain(Target.ref, name))

    def held_like(self, organization_id: str, kind: str, name: str) -> list[Target]:
        """The keys or grants whose account has this login in some domain."""
        column = Target.state["account"].as_string()
        return self._targets(organization_id, kind, _in_a_domain(column, name))

    def add_targets(
        self, organization_id: str, targets: Iterable[tuple[str, str, dict[str, Any]]], at: datetime
    ) -> int:
        """Store (kind, ref, state) of those that are not there yet. One that is keeps its state."""
        held = {
            (row[0], row[1].casefold())
            for row in self._session.execute(
                select(Target.kind, Target.ref).where(Target.organization_id == organization_id)
            )
        }
        rows = []
        for kind, ref, state in targets:
            if (key := (kind, ref.casefold())) in held:
                continue
            held.add(key)
            rows.append(
                {
                    "id": str(uuid4()),
                    "organization_id": organization_id,
                    "kind": kind,
                    "ref": ref,
                    "state": state,
                    "changed_by_run": None,
                    "updated_at": at,
                }
            )
        if rows:
            self._session.execute(insert(cast(Table, Target.__table__)), rows)
        return len(rows)

    # What the demo's simulated systems are made from (datagen/demo_response.py): generated data
    def demo_accounts(self, organization_id: str) -> list[tuple[str, bool]]:
        found = self._session.execute(
            select(IdentityRecord.external_id, IdentityRecord.enabled)
            .where(
                IdentityRecord.organization_id == organization_id,
                IdentityRecord.synthetic.is_(True),
            )
            .order_by(IdentityRecord.external_id)
        )
        return [(row[0], row[1]) for row in found]

    def demo_grants(self, organization_id: str) -> list[tuple[str, str, str | None, bool]]:
        found = self._session.execute(
            select(
                IntegrationRecord.external_id,
                IntegrationRecord.name,
                IntegrationRecord.owner,
                IntegrationRecord.enabled,
            )
            .where(
                IntegrationRecord.organization_id == organization_id,
                IntegrationRecord.synthetic.is_(True),
            )
            .order_by(IntegrationRecord.external_id)
        )
        return [(row[0], row[1], row[2], row[3]) for row in found]

    def demo_keys(self, organization_id: str, types: Collection[str]) -> list[tuple[str, str]]:
        """(key, the login it belongs to)"""
        found = self._session.execute(
            select(CredentialRecord.credential_id, IdentityRecord.external_id)
            .join(IdentityRecord, IdentityRecord.id == CredentialRecord.identity_id)
            .where(
                IdentityRecord.organization_id == organization_id,
                CredentialRecord.synthetic.is_(True),
                CredentialRecord.active.is_(True),
                CredentialRecord.type.in_(types),
            )
            .order_by(CredentialRecord.credential_id)
        )
        return [(row[0], row[1]) for row in found]

    def demo_hypervisors(self, organization_id: str) -> list[str]:
        return list(
            self._session.scalars(
                select(InfraAssetRecord.name)
                .where(
                    InfraAssetRecord.organization_id == organization_id,
                    InfraAssetRecord.synthetic.is_(True),
                    InfraAssetRecord.kind == "hypervisor",
                )
                .order_by(InfraAssetRecord.name)
            )
        )

    def save_target(
        self, target: Target, state: dict[str, Any], run: str | None, at: datetime
    ) -> None:
        self._session.execute(
            update(Target)
            .where(Target.id == target.id)
            .values(state=state, changed_by_run=run, updated_at=at)
        )

    def note_on(self, target: Target, state: dict[str, Any]) -> None:
        """Store a state that differs in its hidden parts only: nothing has changed."""
        self._session.execute(update(Target).where(Target.id == target.id).values(state=state))

    def target_page(
        self, kind: str | None, search: str | None, offset: int, limit: int
    ) -> tuple[list[Target], int]:
        wanted: list[ColumnElement[bool]] = []
        if kind is not None:
            wanted.append(Target.kind == kind)
        if search and (text := search.strip()):
            wanted.append(func.lower(Target.ref).like(f"%{_like(text.lower())}%", escape="\\"))
        total = self._session.scalar(select(func.count()).select_from(Target).where(*wanted)) or 0
        rows = self._session.scalars(
            select(Target)
            .where(*wanted)
            .order_by(Target.updated_at.desc(), Target.kind, Target.ref, Target.id)
            .offset(offset)
            .limit(limit)
        )
        return list(rows), total

    # Runs ---------------------------------------------------------------------------------------
    def add_run(
        self, organization_id: str, values: dict[str, Any], actions: Iterable[dict[str, Any]]
    ) -> Run:
        """Give it the organization's next number and store it. Hold the organization first."""
        highest = self._session.scalar(
            select(func.max(Run.number)).where(Run.organization_id == organization_id)
        )
        run = Run(
            id=str(uuid4()), organization_id=organization_id, number=(highest or 0) + 1, **values
        )
        self._session.add(run)
        self._session.flush()
        rows = [
            {
                "id": str(uuid4()),
                "organization_id": organization_id,
                "run_id": run.id,
                "rollback": "none",
                **action,
            }
            for action in actions
        ]
        if rows:
            self._session.execute(insert(Action), rows)
        return run

    def run(self, run_id: str) -> Run | None:
        """As it is stored now."""
        return self._session.scalars(
            select(Run).where(Run.id == run_id).execution_options(populate_existing=True)
        ).first()

    def change_run(
        self, run_id: str, status: str, values: dict[str, Any], *, not_started: bool = False
    ) -> bool:
        """Change it if it still has that status. False: somebody else was first."""
        statement = update(Run).where(Run.id == run_id, Run.status == status)
        if not_started:
            statement = statement.where(Run.started_at.is_(None))
        found = self._session.execute(
            statement.values(**values).execution_options(synchronize_session=False)
        )
        return cast(CursorResult[Any], found).rowcount == 1

    def actions(self, run_id: str) -> list[Action]:
        return list(
            self._session.scalars(
                select(Action)
                .where(Action.run_id == run_id)
                .order_by(Action.position)
                .execution_options(populate_existing=True)
            )
        )

    def action(self, action_id: str) -> Action | None:
        return self._session.scalars(
            select(Action).where(Action.id == action_id).execution_options(populate_existing=True)
        ).first()

    def change_action(self, action_id: str, values: dict[str, Any]) -> None:
        self._session.execute(update(Action).where(Action.id == action_id).values(**values))

    def end_waiting(self, run_id: str, reason: str) -> None:
        """The steps of a run that will not happen any more."""
        self._session.execute(
            update(Action)
            .where(Action.run_id == run_id, Action.status == "waiting")
            .values(status="skipped", reason=reason)
        )

    def queued(self) -> list[str]:
        """Runs that may start and have not, the oldest first."""
        return list(
            self._session.scalars(
                select(Run.id)
                .where(Run.status == "running", Run.started_at.is_(None))
                .order_by(Run.created_at, Run.number)
            )
        )

    def running(self) -> list[str]:
        return list(
            self._session.scalars(
                select(Run.id).where(Run.status == "running").order_by(Run.created_at, Run.number)
            )
        )

    def half_undone(self) -> list[str]:
        """Runs of which steps were undone without that being written on the run."""
        undone = select(Action.id).where(Action.run_id == Run.id, Action.rollback == "done")
        return list(
            self._session.scalars(
                select(Run.id)
                .where(Run.status.in_(("done", "failed")), undone.exists())
                .order_by(Run.created_at, Run.number)
            )
        )

    def handled(self, incident_id: str) -> set[str]:
        """The playbooks this incident had a real run of, whatever became of it."""
        return set(
            self._session.scalars(
                select(Run.playbook_id)
                .where(Run.incident_id == incident_id, Run.dry_run.is_(False))
                .distinct()
            )
        )

    def automatic_actions(self, organization_id: str, since: datetime) -> int:
        """Steps that automatic runs took since then, with those that are about to be taken."""
        return (
            self._session.scalar(
                select(func.count())
                .select_from(Action)
                .join(Run, Run.id == Action.run_id)
                .where(
                    Run.organization_id == organization_id,
                    Run.started_by_rule.is_(True),
                    Run.dry_run.is_(False),
                    Run.decided_by.is_(None),
                    Action.target_kind != "none",
                    or_(
                        Action.started_at >= since,
                        and_(Run.status == "running", Action.status == "waiting"),
                    ),
                )
            )
            or 0
        )

    def _rows(self, wanted: list[ColumnElement[bool]], offset: int, limit: int) -> list[RunRow]:
        undoable = select(Action.id).where(Action.run_id == Run.id, *UNDOABLE).exists()
        rows = self._session.execute(
            select(Run, IncidentRecord.number, undoable)
            .outerjoin(IncidentRecord, IncidentRecord.id == Run.incident_id)
            .where(*wanted)
            .order_by(Run.created_at.desc(), Run.number.desc(), Run.id)
            .offset(offset)
            .limit(limit)
            .execution_options(populate_existing=True)
        )
        return [
            RunRow(
                row[0],
                row[1],
                bool(row[2]) and row[0].status in OVER and not row[0].dry_run,
            )
            for row in rows
        ]

    def row(self, run_id: str) -> RunRow | None:
        found = self._rows([Run.id == run_id], 0, 1)
        return found[0] if found else None

    def page(self, status: str | None, incident_id: str | None, offset: int, limit: int) -> RunPage:
        """Newest first. The counts by status are over all of the incident's runs, or all runs, so
        choosing a status does not hide the others."""
        wanted: list[ColumnElement[bool]] = []
        if incident_id is not None:
            wanted.append(Run.incident_id == incident_id)
        by_status = {
            row[0]: row[1]
            for row in self._session.execute(
                select(Run.status, func.count()).where(*wanted).group_by(Run.status)
            )
        }
        if status is not None:
            wanted.append(Run.status == status)
        total = sum(by_status.values()) if status is None else by_status.get(status, 0)
        return RunPage(self._rows(wanted, offset, limit), total, by_status)

    # Purge --------------------------------------------------------------------------------------
    def purge(self, *, synthetic: bool, source: str | None) -> list[LiveChangesLeft]:
        """Remove what belongs to a dataset that is being deleted (FND-11). Call it before
        IncidentRepository.purge: which runs had to do with a source is known from the alerts and
        evidence of their incidents.

        Generated data: every simulated target, and the runs on generated incidents. A real source:
        the runs stay, as a record of what was done, but not whom they were about, and those that
        wait or are running end. Returns what they changed in real systems, which can no longer be
        undone from here."""
        if synthetic:  # such an incident never reaches a real system
            self._session.execute(delete(Target))
            self._session.execute(delete(Run).where(Run.synthetic.is_(True)))
            return []
        # Whoever is doing a step holds the organization while writing it down.
        for organization_id in self._session.scalars(
            select(Run.organization_id).where(Run.status.in_(_OPEN)).distinct()
        ).all():
            self._session.execute(
                update(OrganizationRecord)
                .where(OrganizationRecord.id == organization_id)
                .values(updated_at=OrganizationRecord.updated_at)
                .execution_options(synchronize_session=False)
            )
        self.forget(str(source), _DATA_DELETED, datetime.now(UTC))
        return self.live_changes_left

    def forget(self, source: str, why: str, now: datetime) -> int:
        """The data of this source is being deleted on its own, not as a dataset: erase whom the
        runs were about, as a purge does, and end those that wait or are running. Whoever is doing
        a step then finds the run over and writes nothing more. Hold the organization, and call it
        before the alerts go. Returns how many were ended; `live_changes_left` then has what they
        changed in real systems."""
        touched = self._with_data_of(source)
        self.live_changes_left = self._live_changes(touched)
        self._erase(touched)
        ended = 0
        for ids in _chunks(touched):
            for run in self._session.scalars(
                select(Run)
                .where(Run.incident_id.in_(ids), Run.status.in_(_OPEN))
                .execution_options(populate_existing=True)
            ).all():
                self._end_now(run, why, now)
                ended += 1
        return ended

    def _live_changes(self, incident_ids: Collection[str]) -> list[LiveChangesLeft]:
        """What live runs on these incidents changed, or may have, that could still be undone."""
        counts: Counter[tuple[str, str, str]] = Counter()
        place = Action.after["_live"]
        # A step that is being done writes this down right before it asks for the change.
        under_way = and_(
            Action.status == "running", place["id"].as_string().is_not(None),
            Action.reversible.is_(True),
        )  # fmt: skip
        # A step that found the account already changed relied on another run and made no change of
        # its own, so it must not be double-counted as a second live change.
        changed = and_(Action.status != "no_change", *UNDOABLE)
        for ids in _chunks(incident_ids):
            for row in self._session.execute(
                select(Run.organization_id, place["system"].as_string(), place["where"].as_string())
                .join(Action, Action.run_id == Run.id)
                .where(
                    Run.incident_id.in_(ids), Run.live.is_(True), Run.dry_run.is_(False),
                    or_(changed, under_way),
                )
            ):  # fmt: skip
                counts[row[0], str(row[1]), str(row[2])] += 1
        names = {
            (c.organization_id, c.kind, str(value).lower()): c.name
            for c in self._session.scalars(select(LiveConnectionRecord))
            for value in c.settings.values()
        }
        return [
            LiveChangesLeft(
                system=system, tenant=tenant, changes=n,
                connection=names.get((organization_id, system, tenant.lower())),
            )
            for (organization_id, system, tenant), n in sorted(counts.items())
        ]  # fmt: skip

    def _end_now(self, run: Run, why: str, now: datetime) -> None:
        cut_off = (
            (
                "timed_out",
                f"{why}, so nobody here knows whether it was changed: look in the real system",
            )
            if run.live
            else ("failed", f"{why}. The target was not changed")
        )
        self._session.execute(
            update(Action)
            .where(Action.run_id == run.id, Action.status == "running")
            .values(status=cut_off[0], reason=cut_off[1], finished_at=now)
            .execution_options(synchronize_session=False)
        )
        self.end_waiting(run.id, why)
        waited = run.status == "waiting_approval"
        values: dict[str, Any] = {"status": "rejected" if waited else "failed", "finished_at": now}
        if waited:
            values["decision_reason"] = why
        self.change_run(run.id, run.status, values)

    def _with_data_of(self, source: str) -> set[str]:
        """The incidents with an alert or a copied event of this source."""
        touched: set[str] = set(
            self._session.scalars(
                select(IncidentEvidenceRecord.incident_id).where(
                    IncidentEvidenceRecord.source_id == source
                )
            )
        )
        with_runs = select(Run.incident_id).where(Run.incident_id.is_not(None))
        for row in self._session.execute(
            select(AlertRecord.incident_id, AlertRecord.sources).where(
                AlertRecord.incident_id.in_(with_runs)
            )
        ):
            if source in row.sources:
                touched.add(str(row.incident_id))
        return touched

    def _erase(self, incident_ids: Collection[str]) -> None:
        for ids in _chunks(incident_ids):
            mine = select(Run.id).where(Run.incident_id.in_(ids))
            self._session.execute(
                update(Action)
                .where(Action.run_id.in_(mine), Action.target_kind != "none")
                .values(target=None)
                .execution_options(synchronize_session=False)
            )
            self._session.execute(  # whose key or grant it was stands in the states
                update(Action)
                .where(Action.run_id.in_(mine))
                .values(before=null(), after=null())
                .execution_options(synchronize_session=False)
            )
            self._session.execute(
                update(Action)
                .where(Action.run_id.in_(mine), Action.rollback == "failed")
                .values(rollback_reason=_ERASED)
                .execution_options(synchronize_session=False)
            )
            self._session.execute(
                update(Action)
                .where(Action.run_id.in_(mine), Action.reason.is_not(None))
                .values(reason=_ERASED)
                .execution_options(synchronize_session=False)
            )
            self._session.execute(
                update(Run)
                .where(Run.incident_id.in_(ids), Run.decision_reason.is_not(None))
                .values(decision_reason=_ERASED)
                .execution_options(synchronize_session=False)
            )
            for run in self._session.scalars(select(Run).where(Run.incident_id.in_(ids))):
                if run.blocked_reasons:
                    run.blocked_reasons = [_ERASED]
        self._session.flush()


def _in_a_domain(column: Any, name: str) -> ColumnElement[bool]:
    text = _like(name.lower())
    return or_(
        func.lower(column).like(f"{text}@%", escape="\\"),
        func.lower(column).like(f"%\\\\{text}", escape="\\"),
    )


def _is_one_of(column: Any, values: Collection[str]) -> ColumnElement[bool]:
    """In any letter case. SQLite's lower() knows only A to Z, so the text as given counts too."""
    found: ColumnElement[bool] = or_(
        column.in_(list(values)), func.lower(column).in_([v.lower() for v in values])
    )
    return found
