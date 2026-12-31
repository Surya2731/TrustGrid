"""Settings an administrator changed in the app (UI-12). Never commits."""

from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from trustgrid.db.models import AuditRecord, PlatformSettingRecord

CHANGED = "settings.updated"


class PlatformSettingRepository:
    def __init__(self, session: Session) -> None:
        self._session = session

    def all(self) -> dict[str, PlatformSettingRecord]:
        """Without what is kept here but is not a setting: such a key has a dot."""
        rows = self._session.scalars(select(PlatformSettingRecord))
        return {row.key: row for row in rows if "." not in row.key}

    def get(self, key: str) -> PlatformSettingRecord | None:
        """As it is stored now."""
        return self._session.get(PlatformSettingRecord, key, populate_existing=True)

    def version(self) -> str:
        """The audit entry of the last change. It is written with the change, never removed, and no
        two are the same, so going back to an earlier value gives a new version too."""
        last = select(AuditRecord.id).where(AuditRecord.action == CHANGED)
        return self._session.scalar(last.order_by(AuditRecord.seq.desc()).limit(1)) or "0"

    def save(self, key: str, value: Any, *, by: str, at: datetime) -> None:
        record = self._session.get(PlatformSettingRecord, key)
        if record is None:
            record = PlatformSettingRecord(key=key)
            self._session.add(record)
        record.value = value
        record.updated_by = by
        record.updated_at = at

    def remove(self, key: str) -> None:
        record = self._session.get(PlatformSettingRecord, key)
        if record is not None:
            self._session.delete(record)
