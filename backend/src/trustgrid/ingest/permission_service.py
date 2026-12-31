"""Import a permissions (IDN-04), roles (IDN-05), credentials (IDN-06) or MFA (IDN-07) file.

A permissions file says who holds which permission and when it was last used; a roles file says
who holds which role, until when, and when it was last used; a credentials file says which
credentials (keys, tokens, certificates, passwords) an identity has, when each was issued or last
rotated, and when it was last used. Never a secret. An MFA file says which kinds of multi-factor
method an identity has enrolled, or that it has none. The AWS credential report is also read (for
credentials and MFA), and for MFA the Entra registration report.

Same rules as the identity import: row problems are skipped and reported, file problems reject the
file before anything is stored, strict mode rejects on any bad row, and importing the same file
again changes nothing. A row names its identity by source and external_id, so identities must be
imported first; a row for an identity that is not there is reported, not guessed at. A grant is
identified by (identity, permission, scope). Grants missing from a later file are kept: a file adds
and updates, it does not remove.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy.orm import Session

from trustgrid.core.config import Settings
from trustgrid.core.errors import InvalidFileError, InvalidRequestError
from trustgrid.db.repositories import (
    CredentialRepository,
    GrantRepository,
    IdentityRepository,
    ImportRepository,
    MfaRepository,
    RoleRepository,
)
from trustgrid.ingest.credential_formats import expand_aws_credential_report
from trustgrid.ingest.files import FileLimits, decode_upload, read_csv, read_json
from trustgrid.ingest.formats import validate_options
from trustgrid.ingest.mfa_formats import expand_aws_mfa, expand_entra_mfa
from trustgrid.ingest.permissions import (
    CREDENTIAL_COLUMNS,
    CREDENTIAL_REQUIRED,
    MFA_COLUMNS,
    MFA_REQUIRED,
    PERMISSION_COLUMNS,
    PERMISSION_REQUIRED,
    ROLE_COLUMNS,
    ROLE_REQUIRED,
    ParsedPermission,
    PermissionRowResult,
    parse_credential,
    parse_mfa,
    parse_permission,
    parse_role,
)
from trustgrid.ingest.report import log, store_report
from trustgrid.ingest.service import safe_filename
from trustgrid.schemas.credential import Credential
from trustgrid.schemas.imports import (
    ImportFormat,
    ImportReport,
    ImportStatus,
    RowError,
    SourceFormatName,
)
from trustgrid.schemas.mfa import MfaMethod
from trustgrid.schemas.permission import PermissionGrant
from trustgrid.schemas.role import RoleGrant

GrantType = Literal["permissions", "roles", "credentials", "mfa"]
Expander = Callable[[dict[str, Any], str], list[dict[str, Any]]]


@dataclass(frozen=True)
class _Kind:
    """What differs between the two files."""

    name_field: str  # the column that names the grant
    required: tuple[str, ...]
    columns: tuple[str, ...]
    parse: Callable[[int, dict[str, Any], FileLimits], PermissionRowResult]
    compared: tuple[str, ...]  # fields an import may change
    empty: dict[str, Any]  # values of a grant the file says nothing more about
    model: type[PermissionGrant] | type[RoleGrant] | type[Credential] | type[MfaMethod]
    scoped: bool = True  # False: a credential has no scope
    duplicate: str = "Another row has the same identity, name and scope"
    # A directory export (source_format) that is read by turning each of its records into rows of
    # our layout, and the extra columns that export must have.
    expanders: dict[str, Expander] = field(default_factory=dict)
    export_required: dict[str, tuple[str, ...]] = field(default_factory=dict)


_KINDS: dict[GrantType, _Kind] = {
    "permissions": _Kind(
        "permission",
        PERMISSION_REQUIRED,
        PERMISSION_COLUMNS,
        parse_permission,
        ("granted_at", "last_used", "usage_known"),
        {"granted_at": None, "last_used": None, "usage_known": False},
        PermissionGrant,
    ),
    "roles": _Kind(
        "role",
        ROLE_REQUIRED,
        ROLE_COLUMNS,
        parse_role,
        ("granted_at", "expires_at", "last_used", "usage_known"),
        {"granted_at": None, "expires_at": None, "last_used": None, "usage_known": False},
        RoleGrant,
    ),
    "credentials": _Kind(
        "credential_id",
        CREDENTIAL_REQUIRED,
        CREDENTIAL_COLUMNS,
        parse_credential,
        ("type", "issued_at", "last_used", "usage_known", "active", "fingerprint", "environment"),
        {
            "type": "other",
            "issued_at": None,
            "last_used": None,
            "usage_known": False,
            "active": True,
            "fingerprint": None,
            "environment": None,
        },
        Credential,
        scoped=False,
        duplicate="Another row has the same identity and credential_id",
        expanders={"aws_iam": expand_aws_credential_report},
    ),
    "mfa": _Kind(
        "method",
        MFA_REQUIRED,
        MFA_COLUMNS,
        parse_mfa,
        ("active",),
        {"active": True},
        MfaMethod,
        scoped=False,
        duplicate="Another row has the same identity and method",
        expanders={"aws_iam": expand_aws_mfa, "entra_id": expand_entra_mfa},
        export_required={"aws_iam": ("mfa_active",)},
    ),
}


def allowed_source_formats(import_type: GrantType) -> frozenset[str]:
    """The layouts a file of this kind can be in: ours, and the exports that are read."""
    return frozenset({"generic", *_KINDS[import_type].expanders})


class GrantImportService:
    def __init__(self, session: Session, settings: Settings, import_type: GrantType) -> None:
        self._settings = settings
        self._type = import_type
        self._kind = _KINDS[import_type]
        self._identities = IdentityRepository(session)
        self._grants: GrantRepository | RoleRepository | CredentialRepository | MfaRepository
        if import_type == "permissions":
            self._grants = GrantRepository(session)
        elif import_type == "roles":
            self._grants = RoleRepository(session)
        elif import_type == "credentials":
            self._grants = CredentialRepository(session)
        else:
            self._grants = MfaRepository(session)
        self._imports = ImportRepository(session)

    def run(
        self,
        *,
        user_id: str,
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
        expand = self._kind.expanders.get(source_format)
        if source_format != "generic" and expand is None:
            raise InvalidRequestError(
                f"A {self._type} file cannot be in the {source_format} format"
            )
        limits = FileLimits(
            max_rows=self._settings.import_max_rows,
            max_columns=self._settings.import_max_columns,
            max_cell_chars=self._settings.import_max_cell_chars,
        )
        try:
            text = decode_upload(data)
            if file_format == "csv":
                _columns, records = (
                    read_csv(
                        text,
                        limits,
                        (*fmt.required_columns, *self._kind.export_required.get(source_format, ())),
                        lowercase_known=False,
                    )
                    if expand is not None
                    else read_csv(
                        text, limits, self._kind.required, known=frozenset(self._kind.columns)
                    )
                )
            else:
                records = read_json(text, limits, fmt.json_unwrap if expand else None)

            parsed_rows: list[tuple[int, ParsedPermission]] = []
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
                # An AWS credential report row holds several credentials, each one a row of ours.
                rows = expand(record, source_tag) if expand and source_tag else [record]
                for row in rows:
                    result = self._kind.parse(number, row, limits)
                    if result.parsed is None:
                        errors.extend(result.errors)
                    else:
                        parsed_rows.append((number, result.parsed))
        except InvalidFileError as error:
            log.warning("import_rejected", reason=error.details["reason"], user_id=user_id)  # type: ignore[index]
            raise

        errors.extend(self._drop_duplicates(parsed_rows))
        identity_ids = self._identities.ids_by_key({p.fields["source"] for _, p in parsed_rows})
        errors.extend(self._drop_unknown(parsed_rows, identity_ids))
        errors.sort(key=lambda e: e.row)
        failed_rows = len({e.row for e in errors})

        created = updated = unchanged = 0
        status: ImportStatus
        if strict and errors:
            status = "rejected"
        else:
            created, updated, unchanged = self._apply(parsed_rows, identity_ids)
            status = "completed_with_errors" if errors else "completed"

        return store_report(
            self._imports,
            user_id=user_id,
            import_type=self._type,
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

    def _key(self, parsed: ParsedPermission) -> tuple[str, str, str, str]:
        f = parsed.fields
        return f["source"], f["external_id"], f[self._kind.name_field], f.get("scope", "")

    def _drop_duplicates(self, rows: list[tuple[int, ParsedPermission]]) -> list[RowError]:
        seen: set[tuple[str, str, str, str]] = set()
        errors: list[RowError] = []
        kept: list[tuple[int, ParsedPermission]] = []
        for number, parsed in rows:
            key = self._key(parsed)
            if key in seen:
                errors.append(
                    RowError(
                        row=number,
                        field=None,
                        code="duplicate_in_file",
                        message=self._kind.duplicate,
                    )
                )
            else:
                seen.add(key)
                kept.append((number, parsed))
        rows[:] = kept
        return errors

    @staticmethod
    def _drop_unknown(
        rows: list[tuple[int, ParsedPermission]], identity_ids: dict[tuple[str, str], str]
    ) -> list[RowError]:
        errors: list[RowError] = []
        kept: list[tuple[int, ParsedPermission]] = []
        for number, parsed in rows:
            if (parsed.fields["source"], parsed.fields["external_id"]) in identity_ids:
                kept.append((number, parsed))
            else:
                errors.append(
                    RowError(
                        row=number,
                        field=None,
                        code="unknown_identity",
                        message="No imported identity has this source and external_id",
                    )
                )
        rows[:] = kept
        return errors

    def _apply(
        self, rows: list[tuple[int, ParsedPermission]], identity_ids: dict[tuple[str, str], str]
    ) -> tuple[int, int, int]:
        kind = self._kind
        existing = self._grants.existing_by_key({p.fields["source"] for _, p in rows})
        new: list[Any] = []
        changed: list[Any] = []
        unchanged = 0
        for _, parsed in rows:
            f = parsed.fields
            identity_id = identity_ids[(f["source"], f["external_id"])]
            scope = f.get("scope", "") if kind.scoped else ""
            name = f[kind.name_field]
            current = existing.get((identity_id, name, scope))
            target: dict[str, Any] = (
                {field: getattr(current, field) for field in kind.compared}
                if current is not None
                else dict(kind.empty)
            )
            target.update({k: v for k, v in f.items() if k in kind.compared})
            identity = {"identity_id": identity_id, kind.name_field: name}
            if kind.scoped:
                identity["scope"] = scope
            if current is None:
                new.append(kind.model(**identity, **target))
            elif all(getattr(current, field) == target[field] for field in kind.compared):
                unchanged += 1
            else:
                changed.append(kind.model(id=current.id, **identity, **target))
        self._grants.add_many(new)
        self._grants.update_many(changed)
        return len(new), len(changed), unchanged
