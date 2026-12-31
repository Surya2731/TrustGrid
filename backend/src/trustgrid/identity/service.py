"""Classify the stored inventory (IDN-02).

Every identity whose class the source system did not state is classified again from scratch, so
the result never depends on the order files were imported in: importing a sanctioned directory
later can turn a shadow account back into a normal one, and removing it can do the opposite.
Results are computed in memory first and written afterwards in one bulk update, and only rows
whose result changed are written.
"""

from dataclasses import dataclass

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.logging import get_logger
from trustgrid.db.repositories import IdentityRepository
from trustgrid.identity.classifier import Context, Subject, account_keys, classify

log = get_logger("trustgrid.classify")
_CHUNK = 5000


@dataclass(frozen=True)
class ClassifyResult:
    examined: int
    changed: int
    by_class: dict[str, int]


class ClassificationService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._identities = IdentityRepository(session)
        self._sanctioned = frozenset(settings.sanctioned_sources)

    def run(self) -> ClassifyResult:
        """Classify everything the source did not classify. The caller commits."""
        context = Context(self._sanctioned, self._known_accounts())
        changes: list[dict[str, object]] = []
        by_class: dict[str, int] = {}
        rows = self._identities.for_classification()
        for row in rows:
            found = classify(
                Subject(row.source, row.external_id, row.name, row.owner, row.raw_attributes or {}),
                context,
            )
            label = found.identity_class.value if found.identity_class else "unclassified"
            by_class[label] = by_class.get(label, 0) + 1
            stored = row.identity_class if row.identity_class else None
            if (
                stored != (found.identity_class.value if found.identity_class else None)
                or row.class_source != "rule"
                or row.class_rule != found.rule
                or row.class_reason != found.reason
            ):
                changes.append(
                    {
                        "id": row.id,
                        "identity_class": found.identity_class.value
                        if found.identity_class
                        else None,
                        "class_source": "rule",
                        "class_rule": found.rule,
                        "class_reason": found.reason,
                    }
                )
        for start in range(0, len(changes), _CHUNK):
            self._identities.set_classes(changes[start : start + _CHUNK])
        log.info("classification_done", examined=len(rows), changed=len(changes))
        return ClassifyResult(examined=len(rows), changed=len(changes), by_class=by_class)

    def _known_accounts(self) -> frozenset[str]:
        keys: set[str] = set()
        for row in self._identities.accounts_in_sources(self._sanctioned):
            keys |= account_keys(
                Subject(row.source, row.external_id, row.name, None, row.raw_attributes or {})
            )
        return frozenset(keys)
