"""Run an import: read the file, validate every row, then add or update identities (FND-09).

Row problems never stop the import (those rows are skipped and reported); file-level problems
reject the whole file before anything is touched. All database changes happen in the caller's
transaction, so a failure part-way leaves nothing behind. Importing the same file again changes
nothing: a row is "unchanged" when every value it provides already matches what is stored.
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Row
from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import InvalidFileError
from trustgrid.db.repositories import IdentityRepository, ImportRepository
from trustgrid.identity.classifier import Subject, classify
from trustgrid.identity.service import ClassificationService
from trustgrid.ingest.files import FileLimits, decode_upload, read_csv, read_json
from trustgrid.ingest.formats import validate_options
from trustgrid.ingest.identities import ParsedIdentity, parse_identity
from trustgrid.ingest.report import log, store_report
from trustgrid.schemas.identity import Identity
from trustgrid.schemas.imports import (
    ImportFormat,
    ImportReport,
    ImportStatus,
    ImportType,
    RowError,
    SourceFormatName,
)

_COMPARED = (
    "name",
    "identity_class",
    "enabled",
    "last_login",
    "account_created",
    "owner",
    "class_source",
    "class_rule",
    "class_reason",
    "raw_attributes",
    "synthetic",
)


def safe_filename(name: str | None) -> str | None:
    """A display-only name: no directories, no control characters, at most 255 characters."""
    if not name:
        return None
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    base = "".join(ch for ch in base if ch.isprintable()).strip()
    return base[:255] or None


def _target_values(existing: Row[Any] | None, parsed: ParsedIdentity) -> dict[str, Any]:
    """The values the stored identity should have: stored ones, overridden by what the row gives."""
    values: dict[str, Any] = (
        {name: getattr(existing, name) for name in _COMPARED}
        if existing is not None
        else {"raw_attributes": {}}
    )
    stored_class = values.get("identity_class")
    values.update({k: v for k, v in parsed.fields.items() if k in _COMPARED})
    if parsed.extras is not None:
        values["raw_attributes"] = parsed.extras
    if "identity_class" in parsed.fields:
        if parsed.fields["identity_class"]:
            # The file states the class: it outranks anything the rules decided.
            values.update(class_source="source", class_rule=None, class_reason=None)
        elif values.get("class_source") == "source":
            # An empty cell takes a stated class back; the rules decide again afterwards.
            values.update(
                identity_class=None, class_source=None, class_rule=None, class_reason=None
            )
        else:
            # Nothing was stated, so an empty cell changes nothing (the rules' result stays).
            values["identity_class"] = stored_class
    values["synthetic"] = False
    return values


def _same(existing: Row[Any], target: dict[str, Any]) -> bool:
    return all(getattr(existing, name) == target[name] for name in _COMPARED if name in target)


class ImportService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._identities = IdentityRepository(session)
        self._imports = ImportRepository(session)

    def run(
        self,
        *,
        user_id: str,
        import_type: ImportType,
        file_format: ImportFormat,
        data: bytes,
        filename: str | None,
        strict: bool,
        source_format: SourceFormatName = "generic",
        source: str | None = None,
    ) -> ImportReport:
        started = datetime.now(UTC)
        fmt = validate_options(source_format, file_format, source)
        source_tag = source or fmt.default_source
        limits = FileLimits(
            max_rows=self._settings.import_max_rows,
            max_columns=self._settings.import_max_columns,
            max_cell_chars=self._settings.import_max_cell_chars,
        )
        try:
            text = decode_upload(data)
            if file_format == "csv":
                _columns, records = read_csv(
                    text,
                    limits,
                    fmt.required_columns,
                    lowercase_known=fmt.name == "generic",
                )
            else:
                records = read_json(text, limits, fmt.json_unwrap)

            parsed_rows: list[tuple[int, ParsedIdentity]] = []
            errors: list[RowError] = []
            total = 0
            for number, record in records:
                total += 1
                if record is None:
                    code = "not_an_object" if file_format == "json" else "wrong_cell_count"
                    message = (
                        "The item is not an object"
                        if file_format == "json"
                        else "The row has a different number of cells than the header"
                    )
                    errors.append(RowError(row=number, field=None, code=code, message=message))
                    continue
                if source_tag is not None:
                    record = fmt.transform(record, source_tag)
                result = parse_identity(number, record, limits)
                if result.parsed is None:
                    errors.extend(result.errors)
                else:
                    parsed_rows.append((number, result.parsed))
        except InvalidFileError as error:
            log.warning("import_rejected", reason=error.details["reason"], user_id=user_id)  # type: ignore[index]
            raise

        errors.extend(self._drop_duplicates(parsed_rows))
        errors.sort(key=lambda e: e.row)
        failed_rows = len({e.row for e in errors})

        created = updated = unchanged = 0
        status: ImportStatus
        if strict and errors:
            status = "rejected"
        else:
            created, updated, unchanged = self._apply(parsed_rows)
            if (created or updated) and self._settings.sanctioned_sources:
                # What counts as shadow depends on the other rows, so decide again for all.
                ClassificationService(self._session, self._settings).run()
            status = "completed_with_errors" if errors else "completed"

        return store_report(
            self._imports,
            user_id=user_id,
            import_type=import_type,
            file_format=file_format,
            source_format=source_format,
            source=source_tag,
            data=data,
            filename=filename,
            strict=strict,
            started=started,
            status=status,
            total=total,
            errors=errors,
            failed_rows=failed_rows,
            created=created,
            updated=updated,
            unchanged=unchanged,
            neutralized=sum(p.neutralized for _, p in parsed_rows),
            max_errors_kept=self._settings.import_max_errors_kept,
            safe_name=safe_filename(filename),
        )

    @staticmethod
    def _drop_duplicates(rows: list[tuple[int, ParsedIdentity]]) -> list[RowError]:
        """Keep the first row for each (source, external_id); report the later ones."""
        seen: set[tuple[str, str]] = set()
        errors: list[RowError] = []
        kept: list[tuple[int, ParsedIdentity]] = []
        for number, parsed in rows:
            key = (parsed.fields["source"], parsed.fields["external_id"])
            if key in seen:
                errors.append(
                    RowError(
                        row=number,
                        field=None,
                        code="duplicate_in_file",
                        message="Another row in this file has the same source and external_id",
                    )
                )
            else:
                seen.add(key)
                kept.append((number, parsed))
        rows[:] = kept
        return errors

    @staticmethod
    def _rule_class(source: str, external_id: str, target: dict[str, Any]) -> None:
        """Give the values of an identity its rule-decided class now, unless the source stated one.

        Without a sanctioned-sources list a class depends on the identity alone, so rows can be
        classified as they are written and no second pass over the table is needed.
        """
        if target.get("class_source") == "source":
            return
        found = classify(
            Subject(
                source,
                external_id,
                target["name"],
                target.get("owner"),
                target["raw_attributes"],
            )
        )
        target["identity_class"] = found.identity_class
        target["class_source"] = "rule"
        target["class_rule"] = found.rule
        target["class_reason"] = found.reason

    def _apply(self, rows: list[tuple[int, ParsedIdentity]]) -> tuple[int, int, int]:
        in_line = not self._settings.sanctioned_sources
        existing = self._identities.existing_by_key({p.fields["source"] for _, p in rows})
        new: list[Identity] = []
        changed: list[Identity] = []
        unchanged = 0
        for _, parsed in rows:
            source, external_id = parsed.fields["source"], parsed.fields["external_id"]
            current = existing.get((source, external_id))
            target = _target_values(current, parsed)
            if current is not None and _same(current, target):
                unchanged += 1
                continue
            if in_line:
                self._rule_class(source, external_id, target)
            if current is None:
                new.append(Identity(source=source, external_id=external_id, **target))
            else:
                changed.append(
                    Identity(id=current.id, source=source, external_id=external_id, **target)
                )
        self._identities.add_many(new)
        self._identities.update_many(changed)
        return len(new), len(changed), unchanged
