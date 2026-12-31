"""The result of an import: counts, status and the row-level error report (FND-09)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

ImportType = Literal[
    "identities",
    "permissions",
    "roles",
    "credentials",
    "mfa",
    "hr",
    "access_links",
    "integrations",
    "infrastructure",
    "people",
]
ImportFormat = Literal["csv", "json"]
ImportStatus = Literal["completed", "completed_with_errors", "rejected"]
SourceFormatName = Literal["generic", "active_directory", "entra_id", "aws_iam"]


class RowError(BaseModel):
    """One bad row. Messages never contain the submitted value, only the field and the reason."""

    row: int = Field(
        description="CSV: spreadsheet row (the header is row 1). JSON: array position."
    )
    field: str | None
    code: str
    message: str


class ImportReport(BaseModel):
    id: str
    import_type: ImportType
    format: ImportFormat
    source_format: SourceFormatName = Field(description="How the file was interpreted")
    source: str | None = Field(description="Source tag given to every row; null for generic files")
    status: ImportStatus
    filename: str | None
    file_sha256: str
    size_bytes: int
    rows_total: int
    created: int
    updated: int
    unchanged: int
    failed: int
    neutralized_cells: int = Field(description="Cells that started like a formula and were defused")
    strict: bool
    synthetic: bool = Field(description="Always false for imported data")
    errors: list[RowError]
    errors_truncated: bool
    created_by: str
    created_at: datetime
    finished_at: datetime
