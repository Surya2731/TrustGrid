"""Import an integrations file (TRM-01): apps, OAuth grants and API keys.

Same rules as the other imports: a row problem is skipped and reported, a file problem rejects the
file before anything is stored, strict mode rejects on any bad row, and importing the same file
again changes nothing. An integration is identified by its source and external id within the
organization. A changed row updates (including its scopes: a scope removed from the file is
removed); an integration missing from a later file is kept, because a file adds and updates, it
does not remove. Delete them with DELETE /integrations.

Only our own layout is read, and only the columns in ingest.integrations are kept: anything else
in the file (a client secret, notes) is dropped before it reaches the database.
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import InvalidFileError
from trustgrid.core.logging import get_logger
from trustgrid.db.repositories import ImportRepository, IntegrationRepository
from trustgrid.ingest.files import FileLimits, decode_upload, read_csv, read_json
from trustgrid.ingest.integrations import (
    INTEGRATION_COLUMNS,
    INTEGRATION_REQUIRED,
    ParsedIntegration,
    parse_integration,
)
from trustgrid.ingest.report import store_report
from trustgrid.ingest.service import safe_filename
from trustgrid.schemas.imports import ImportFormat, ImportReport, ImportStatus, RowError

log = get_logger("trustgrid.imports")
_COMPARED = (
    "vendor", "name", "kind", "owner", "granted_by", "granted_at", "last_used", "usage_known",
    "enabled", "scopes", "used_scopes", "users", "can_create",
)  # fmt: skip


class IntegrationImportService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._settings = settings
        self._items = IntegrationRepository(session)
        self._imports = ImportRepository(session)

    def run(
        self,
        *,
        user_id: str,
        file_format: ImportFormat,
        data: bytes,
        filename: str | None,
        strict: bool,
    ) -> ImportReport:
        started = datetime.now(UTC)
        limits = FileLimits(
            max_rows=self._settings.import_max_rows,
            max_columns=self._settings.import_max_columns,
            max_cell_chars=self._settings.import_max_cell_chars,
        )
        parsed_rows: list[tuple[int, ParsedIntegration]] = []
        errors: list[RowError] = []
        total = 0
        try:
            text = decode_upload(data)
            if file_format == "csv":
                _columns, records = read_csv(
                    text, limits, INTEGRATION_REQUIRED, known=frozenset(INTEGRATION_COLUMNS)
                )
            else:
                records = read_json(text, limits)
            for number, record in records:
                total += 1
                if record is None:
                    errors.append(
                        RowError(
                            row=number,
                            field=None,
                            code="not_an_object" if file_format == "json" else "wrong_cell_count",
                            message=(
                                "The item is not an object"
                                if file_format == "json"
                                else "The row has a different number of cells than the header"
                            ),
                        )
                    )
                    continue
                result = parse_integration(number, record, limits)
                if result.parsed is None:
                    errors.extend(result.errors)
                else:
                    parsed_rows.append((number, result.parsed))
        except InvalidFileError as error:
            log.warning("import_rejected", reason=error.details["reason"], user_id=user_id)  # type: ignore[index]
            raise

        errors.extend(self._drop_duplicates(parsed_rows))
        errors.sort(key=lambda e: e.row)
        created = updated = unchanged = 0
        status: ImportStatus
        if strict and errors:
            status = "rejected"
        else:
            created, updated, unchanged = self._apply(parsed_rows)
            status = "completed_with_errors" if errors else "completed"

        return store_report(
            self._imports,
            user_id=user_id,
            import_type="integrations",
            file_format=file_format,
            source_format="generic",
            source=None,
            data=data,
            filename=filename,
            strict=strict,
            started=started,
            status=status,
            total=total,
            errors=errors,
            failed_rows=len({e.row for e in errors}),
            created=created,
            updated=updated,
            unchanged=unchanged,
            neutralized=sum(p.neutralized for _, p in parsed_rows),
            max_errors_kept=self._settings.import_max_errors_kept,
            safe_name=safe_filename(filename),
        )

    @staticmethod
    def _drop_duplicates(rows: list[tuple[int, ParsedIntegration]]) -> list[RowError]:
        seen: set[tuple[str, str]] = set()
        errors: list[RowError] = []
        kept: list[tuple[int, ParsedIntegration]] = []
        for number, parsed in rows:
            key = (parsed.fields["source"], parsed.fields["external_id"])
            if key in seen:
                errors.append(
                    RowError(
                        row=number,
                        field="external_id",
                        code="duplicate_in_file",
                        message="This source and external_id appear more than once in the file",
                    )
                )
            else:
                seen.add(key)
                kept.append((number, parsed))
        rows[:] = kept
        return errors

    def _apply(self, rows: list[tuple[int, ParsedIntegration]]) -> tuple[int, int, int]:
        existing = self._items.existing_by_key()
        new: list[dict[str, Any]] = []
        changes: list[tuple[str, dict[str, Any]]] = []
        unchanged = 0
        for _, parsed in rows:
            fields = parsed.fields
            current = existing.get((fields["source"], fields["external_id"]))
            if current is None:
                new.append(fields)
                continue
            changed = {
                name: fields[name]
                for name in _COMPARED
                if name in fields and getattr(current, name) != fields[name]
            }
            if changed:
                changes.append((current.id, changed))
            else:
                unchanged += 1
        self._items.add_many(new)
        self._items.update_many(changes)
        return len(new), len(changes), unchanged
