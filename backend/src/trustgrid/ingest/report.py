"""Build, store and log the report of one import (shared by the identity and permission imports)."""

import hashlib
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from trustgrid.core.logging import get_logger
from trustgrid.db.repositories import ImportRepository
from trustgrid.schemas.imports import (
    ImportFormat,
    ImportReport,
    ImportStatus,
    ImportType,
    RowError,
    SourceFormatName,
)

log = get_logger("trustgrid.import")


def make_report(
    *,
    user_id: str,
    import_type: ImportType,
    file_format: ImportFormat,
    source_format: SourceFormatName,
    source: str | None,
    data: bytes,
    filename: str | None,
    strict: bool,
    started: datetime,
    status: ImportStatus,
    total: int,
    errors: list[RowError],
    failed_rows: int,
    created: int,
    updated: int,
    unchanged: int,
    neutralized: int,
    max_errors_kept: int,
    safe_name: str | None,
    file_hash: str | None = None,  # instead of the plain hash of the file
) -> ImportReport:
    """The report, not stored yet."""
    return ImportReport(
        id=str(uuid4()),
        import_type=import_type,
        format=file_format,
        source_format=source_format,
        source=source,
        status=status,
        filename=safe_name,
        file_sha256=file_hash or hashlib.sha256(data).hexdigest(),
        size_bytes=len(data),
        rows_total=total,
        created=created,
        updated=updated,
        unchanged=unchanged,
        failed=failed_rows,
        neutralized_cells=neutralized if status != "rejected" else 0,
        strict=strict,
        synthetic=False,
        errors=errors[:max_errors_kept],
        errors_truncated=len(errors) > max_errors_kept,
        created_by=user_id,
        created_at=started,
        finished_at=datetime.now(UTC),
    )


def keep_report(imports: ImportRepository, report: ImportReport) -> None:
    imports.add(report)
    log.info(
        "import_completed",
        import_id=report.id,
        user_id=report.created_by,
        import_type=report.import_type,
        source_format=report.source_format,
        status=report.status,
        rows=report.rows_total,
        created=report.created,
        updated=report.updated,
        unchanged=report.unchanged,
        failed=report.failed,
    )


def store_report(imports: ImportRepository, **values: Any) -> ImportReport:
    """`make_report` with these values, stored with the data."""
    report = make_report(**values)
    keep_report(imports, report)
    return report
