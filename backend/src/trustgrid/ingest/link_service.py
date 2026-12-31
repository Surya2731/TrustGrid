"""Import an access-links file (IDN-10): group memberships, group roles and role permissions.

Same rules as the other imports: a row problem is skipped and reported, a file problem rejects the
file before anything is stored, strict mode rejects on any bad row, and importing the same file
again changes nothing. An identity is found by its source and external id, so identities must be
imported first; a row for one that is not there is reported, not guessed at. A link has no fields
beyond the two ends and the kind, so there is nothing to update: a file adds links, it never
removes them. Names of groups, roles and permissions match without regard to case.
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import InvalidFileError
from trustgrid.core.logging import get_logger
from trustgrid.db.repositories import IdentityRepository, ImportRepository, LinkRepository
from trustgrid.db.tenancy import organization_for_insert
from trustgrid.ingest.files import FileLimits, decode_upload, read_csv, read_json
from trustgrid.ingest.links import LINK_COLUMNS, LINK_REQUIRED, ParsedLink, parse_link
from trustgrid.ingest.report import store_report
from trustgrid.ingest.service import safe_filename
from trustgrid.schemas.imports import ImportFormat, ImportReport, ImportStatus, RowError

log = get_logger("trustgrid.imports")


def _name_key(name: str) -> str:
    return name.strip().casefold()


class LinkImportService:
    def __init__(self, session: Session, settings: Settings) -> None:
        self._session = session
        self._settings = settings
        self._identities = IdentityRepository(session)
        self._links = LinkRepository(session)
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
        parsed_rows: list[tuple[int, ParsedLink]] = []
        errors: list[RowError] = []
        total = 0
        try:
            text = decode_upload(data)
            if file_format == "csv":
                _columns, records = read_csv(
                    text, limits, LINK_REQUIRED, known=frozenset(LINK_COLUMNS)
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
                result = parse_link(number, record, limits)
                if result.parsed is None:
                    errors.extend(result.errors)
                else:
                    parsed_rows.append((number, result.parsed))
        except InvalidFileError as error:
            log.warning("import_rejected", reason=error.details["reason"], user_id=user_id)  # type: ignore[index]
            raise

        sources = {p.fields["source"] for _, p in parsed_rows if "source" in p.fields}
        identity_ids = self._identities.ids_by_key(sources) if sources else {}
        keyed = self._resolve(parsed_rows, identity_ids, errors)
        errors.extend(self._drop_duplicates(keyed))
        errors.sort(key=lambda e: e.row)

        created = unchanged = 0
        status: ImportStatus
        if strict and errors:
            status = "rejected"
        else:
            created, unchanged = self._apply(keyed)
            status = "completed_with_errors" if errors else "completed"

        return store_report(
            self._imports,
            user_id=user_id,
            import_type="access_links",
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
            updated=0,
            unchanged=unchanged,
            neutralized=sum(p.neutralized for _, p in parsed_rows),
            max_errors_kept=self._settings.import_max_errors_kept,
            safe_name=safe_filename(filename),
        )

    @staticmethod
    def _resolve(
        rows: list[tuple[int, ParsedLink]],
        identity_ids: dict[tuple[str, str], str],
        errors: list[RowError],
    ) -> list[tuple[int, dict[str, Any]]]:
        """The rows as edges, with an identity member found by source and external id."""
        resolved: list[tuple[int, dict[str, Any]]] = []
        for number, parsed in rows:
            f = parsed.fields
            edge: dict[str, Any] = {
                "kind": f["kind"],
                "from_type": f["from_type"],
                "to_ref": f["to"],
                "to_key": _name_key(f["to"]),
            }
            if f["from_type"] == "identity":
                identity_id = identity_ids.get((f["source"], f["from"]))
                if identity_id is None:
                    errors.append(
                        RowError(
                            row=number,
                            field=None,
                            code="unknown_identity",
                            message="No imported identity has this source and external_id",
                        )
                    )
                    continue
                edge.update(identity_id=identity_id, from_key=identity_id, from_ref=f["from"])
            else:
                edge.update(from_key=_name_key(f["from"]), from_ref=f["from"])
            resolved.append((number, edge))
        return resolved

    @staticmethod
    def _key(edge: dict[str, Any]) -> tuple[str, str, str, str]:
        return edge["kind"], edge["from_type"], edge["from_key"], edge["to_key"]

    def _drop_duplicates(self, rows: list[tuple[int, dict[str, Any]]]) -> list[RowError]:
        seen: set[tuple[str, str, str, str]] = set()
        errors: list[RowError] = []
        kept: list[tuple[int, dict[str, Any]]] = []
        for number, edge in rows:
            key = self._key(edge)
            if key in seen:
                errors.append(
                    RowError(
                        row=number,
                        field=None,
                        code="duplicate_in_file",
                        message="This link appears more than once in the file",
                    )
                )
            else:
                seen.add(key)
                kept.append((number, edge))
        rows[:] = kept
        return errors

    def _apply(self, rows: list[tuple[int, dict[str, Any]]]) -> tuple[int, int]:
        organization = organization_for_insert(self._session)
        existing = {k[1:] for k in self._links.existing_keys() if k[0] == organization}
        new = [edge for _, edge in rows if self._key(edge) not in existing]
        self._links.add_many(new)
        return len(new), len(rows) - len(new)
