"""Persistence for connections to real systems, and what is asked about live runs (RSP-10). It
never commits."""

from datetime import datetime
from typing import Any, cast

from sqlalchemy import CursorResult, delete, func, select, update
from sqlalchemy.orm import Session

from trustgrid.db.models import LiveConnectionRecord as Connection
from trustgrid.db.models import PlaybookRunRecord as Run
from trustgrid.db.models import RunActionRecord as Action
from trustgrid.db.response_repository import OVER, UNDOABLE


class LiveRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    # Connections --------------------------------------------------------------------------------
    def all(self) -> list[Connection]:
        return list(
            self._session.scalars(
                select(Connection).order_by(Connection.organization_id, Connection.kind)
            )
        )

    def of(self, organization_id: str) -> dict[str, Connection]:
        """Those of one organization, by the kind of system. It has at most one of each."""
        found = self._session.scalars(
            select(Connection)
            .where(Connection.organization_id == organization_id)
            .execution_options(populate_existing=True)
        )
        return {row.kind: row for row in found}

    def get(self, connection_id: str) -> Connection | None:
        """As it is stored now."""
        return self._session.scalars(
            select(Connection)
            .where(Connection.id == connection_id)
            .execution_options(populate_existing=True)
        ).first()

    def add(self, values: dict[str, Any]) -> Connection:
        row = Connection(**values)
        self._session.add(row)
        self._session.flush()
        return row

    def change(self, connection_id: str, values: dict[str, Any]) -> bool:
        """False: it is gone."""
        found = self._session.execute(
            update(Connection).where(Connection.id == connection_id).values(**values)
        )
        return cast(CursorResult[Any], found).rowcount == 1

    def delete(self, connection_id: str) -> None:
        self._session.execute(delete(Connection).where(Connection.id == connection_id))

    # Live runs ----------------------------------------------------------------------------------
    def still_undoable(self, organization_id: str, kind: str) -> int:
        """Live runs that changed something in such a system which can still be put back."""
        return (
            self._session.scalar(
                select(func.count(func.distinct(Action.run_id)))
                .select_from(Action)
                .join(Run, Run.id == Action.run_id)
                .where(
                    Run.organization_id == organization_id,
                    Run.live.is_(True),
                    Run.dry_run.is_(False),
                    Run.status.in_(OVER),
                    Action.target.like(f"{kind}:%"),
                    *UNDOABLE,
                )
            )
            or 0
        )

    def dry_runs(
        self,
        organization_id: str,
        incident_id: str,
        playbook_id: str,
        version: str,
        since: datetime,
    ) -> list[Run]:
        """The finished dry runs on real systems of the same thing since then, newest first."""
        return list(
            self._session.scalars(
                select(Run)
                .where(
                    Run.organization_id == organization_id,
                    Run.incident_id == incident_id,
                    Run.playbook_id == playbook_id,
                    Run.playbook_version == version,
                    Run.live.is_(True),
                    Run.dry_run.is_(True),
                    Run.status == "done",
                    Run.finished_at >= since,
                )
                .order_by(Run.finished_at.desc(), Run.number.desc())
            )
        )

    def rely_on(self, action: Action) -> list[int]:
        """The numbers of later live runs that did the same to the same thing, may have done it, or
        found it so. The thing is known by the system's own id: a login can be changed."""
        place = ((action.after or {}).get("_live") or {}) if action.finished_at else {}
        if not place:
            return []
        there = Action.after["_live"]
        return list(
            self._session.scalars(
                select(Run.number)
                .join(Action, Action.run_id == Run.id)
                .where(
                    Run.organization_id == action.organization_id,
                    Run.id != action.run_id,
                    Run.live.is_(True),
                    Run.dry_run.is_(False),
                    Run.status != "rolled_back",
                    Action.action == action.action,
                    Action.target_kind == action.target_kind,
                    *(
                        there[key].as_string() == str(place[key])
                        for key in ("system", "id", "where")
                    ),
                    Action.status.in_(("done", "no_change", "timed_out")),
                    Action.rollback != "done",
                    Action.finished_at >= action.finished_at,
                )
                .order_by(Run.number)
                .distinct()
            )
        )

    def owner_run(self, action: Action, place: dict[str, Any]) -> tuple[str, int] | None:
        """The earlier live run whose change this `no_change` step relies on, if any."""
        if not place:
            return None
        there = Action.after["_live"]
        row = self._session.execute(
            select(Run.id, Run.number)
            .join(Action, Action.run_id == Run.id)
            .where(
                Run.organization_id == action.organization_id,
                Run.id != action.run_id,
                Run.live.is_(True),
                Run.dry_run.is_(False),
                Run.status != "rolled_back",
                Action.action == action.action,
                Action.target_kind == action.target_kind,
                *(there[key].as_string() == str(place[key]) for key in ("system", "id", "where")),
                Action.status == "done",
                Action.rollback != "done",
            )
            .order_by(Action.finished_at.desc(), Run.number.desc())
            .limit(1)
        ).first()
        return (str(row[0]), int(row[1])) if row is not None else None
