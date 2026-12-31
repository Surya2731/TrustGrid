"""How an administrator tuned the detection rules (TEL-05). On its own, so that the incident
repository can read it without importing db/repositories.py, which imports the incidents."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgrid.db.models import RuleSettingRecord


class RuleSettingRepository:
    """Admin changes to detection rules (TEL-05). Never commits."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def all(self) -> dict[str, tuple[bool | None, dict[str, Any] | None]]:
        rows = self._session.scalars(select(RuleSettingRecord))
        return {row.rule_id: (row.enabled, row.params) for row in rows}

    def save(
        self, rule_id: str, *, enabled: bool | None, params: dict[str, Any] | None, user_id: str
    ) -> None:
        """Store the setting; a setting that changes nothing (no override at all) is removed."""
        record = self._session.get(RuleSettingRecord, rule_id)
        if enabled is None and not params:
            if record is not None:
                self._session.delete(record)
            return
        if record is None:
            record = RuleSettingRecord(rule_id=rule_id)
            self._session.add(record)
        record.enabled = enabled
        record.params = params or None
        record.updated_by = user_id
        record.updated_at = datetime.now(UTC)
