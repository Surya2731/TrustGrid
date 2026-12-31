"""Consistent database backup and verified restore for PostgreSQL and SQLite (PLT-14).

    python -m trustgrid.db.backup create --out backups/db.tgbackup [--db-url URL]
    python -m trustgrid.db.backup verify --in backups/db.tgbackup
    python -m trustgrid.db.backup restore --in backups/db.tgbackup [--db-url URL]

A `.tgbackup` archive (mode 0600) bundles:
  * `manifest.json` — format version, dialect, alembic revision, payload byte size, SHA-256
    digest, creation time, and per-table row counts;
  * `snapshot.jsonl` (PostgreSQL: point-in-time `REPEATABLE READ READ ONLY` transactional logical
    snapshot across every table in foreign-key order, with no external `pg_dump` dependency) or
    `database.sqlite` (SQLite: online atomic snapshot via `sqlite3.Connection.backup`).

Restore verifies archive structure, payload size, and SHA-256 digest before touching the target
database, restores PostgreSQL in a single atomic transaction (advancing sequences), and verifies
every table's row count against the manifest.
"""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import DateTime, Engine, Table, func, insert, inspect, select, text
from sqlalchemy.engine import make_url

import trustgrid.db.models  # noqa: F401 - register every table on Base.metadata
from trustgrid.core.config import DEFAULT_DB_URL
from trustgrid.core.logging import configure_logging, get_logger
from trustgrid.crypto.envelope import (
    BINARY_MAGIC,
    binary_envelope_version,
    decrypt_bytes,
    encrypt_bytes,
)
from trustgrid.db.base import Base
from trustgrid.db.migrate import current_revision, upgrade
from trustgrid.db.rls import ALL_ORGANIZATIONS, RLS_SETTING
from trustgrid.db.session import create_db_engine, normalize_db_url, redact_db_url
from trustgrid.db.types import UTCDateTime

log = get_logger("trustgrid.db.backup")
FORMAT_VERSION = 1
BACKUP_ENVELOPE_AAD = b"trustgrid-backup-v1"
_ALLOWED_MEMBERS = frozenset({"manifest.json", "snapshot.jsonl", "database.sqlite"})
_HASH_CHUNK = 64 * 1024
_INSERT_CHUNK = 1000


class BackupError(RuntimeError):
    """Raised when a backup cannot be created, verified, or restored safely."""


@dataclass(frozen=True)
class BackupManifest:
    format_version: int
    dialect: str
    alembic_revision: str | None
    created_at: str
    payload_name: str
    payload_size: int
    payload_sha256: str
    row_counts: dict[str, int]
    encrypted: bool = False
    key_version: int | None = None


def is_encrypted_backup(archive_path: Path) -> bool:
    """Return True if ``archive_path`` begins with the TGENC1 binary envelope header."""
    if not archive_path.is_file():
        return False
    with archive_path.open("rb") as fh:
        return bool(fh.read(len(BINARY_MAGIC)) == BINARY_MAGIC)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_HASH_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _row_counts(engine: Engine) -> dict[str, int]:
    existing = set(inspect(engine).get_table_names())
    counts: dict[str, int] = {}
    with engine.connect() as conn:
        if engine.dialect.name == "postgresql":
            conn.execute(
                text(f"SELECT set_config('{RLS_SETTING}', :org, true)"),
                {"org": ALL_ORGANIZATIONS},
            )
        for table in Base.metadata.sorted_tables:
            if table.name in existing:
                counts[table.name] = int(conn.scalar(select(func.count()).select_from(table)) or 0)
    return counts


def _serialize_value(value: Any) -> Any:
    if isinstance(value, datetime):
        aware = value if value.utcoffset() is not None else value.replace(tzinfo=UTC)
        return aware.astimezone(UTC).isoformat()
    return value


def _deserialize_row(table: Table, raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for col in table.columns:
        val = raw.get(col.name)
        if val is not None and isinstance(col.type, DateTime | UTCDateTime):
            parsed = datetime.fromisoformat(str(val))
            val = parsed if parsed.utcoffset() is not None else parsed.replace(tzinfo=UTC)
            if not isinstance(col.type, UTCDateTime):
                val = val.astimezone(UTC).replace(tzinfo=None)
        out[col.name] = val
    return out


def _dump_pg_snapshot(engine: Engine, payload_path: Path) -> dict[str, int]:
    """Stream every table inside one REPEATABLE READ READ ONLY transaction."""
    counts: dict[str, int] = {}
    with engine.connect() as conn:
        conn.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
        conn.execute(
            text(f"SELECT set_config('{RLS_SETTING}', :org, true)"),
            {"org": ALL_ORGANIZATIONS},
        )
        with payload_path.open("w", encoding="utf-8") as fh:
            for table in Base.metadata.sorted_tables:
                order = list(table.primary_key.columns)
                stmt = select(table).order_by(*order) if order else select(table)
                count = 0
                for mapping in conn.execute(stmt).mappings():
                    row = {k: _serialize_value(v) for k, v in mapping.items()}
                    fh.write(json.dumps({"t": table.name, "r": row}, separators=(",", ":")) + "\n")
                    count += 1
                counts[table.name] = count
    return counts


def create_backup(
    db_url: str,
    output_path: Path,
    *,
    encryption_key: tuple[int, bytes] | None = None,
) -> BackupManifest:
    """Create a consistent, checksummed `.tgbackup` archive at `output_path` (mode 0600).

    When ``encryption_key`` is supplied as ``(key_version, dek_bytes)``, the entire archive is
    encrypted with AES-256-GCM (``TGENC1`` envelope, ``BACKUP_ENVELOPE_AAD``) before being written
    to disk (PLT-08).
    """
    parsed = normalize_db_url(db_url)
    dialect = parsed.get_backend_name()
    if dialect not in ("postgresql", "sqlite"):
        raise BackupError(f"Unsupported database dialect: {dialect}")

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    revision = current_revision(db_url)

    with tempfile.TemporaryDirectory(prefix="trustgrid-backup-") as tmp_dir:
        tmp = Path(tmp_dir)
        os.chmod(tmp, 0o700)
        if dialect == "postgresql":
            payload_name = "snapshot.jsonl"
            payload_path = tmp / payload_name
            engine = create_db_engine(db_url)
            try:
                counts = _dump_pg_snapshot(engine, payload_path)
            finally:
                engine.dispose()
        else:
            if parsed.database in (None, "", ":memory:"):
                raise BackupError("Cannot back up an in-memory SQLite database")
            src_path = Path(str(parsed.database))
            if not src_path.is_file():
                raise BackupError(f"SQLite database file not found: {src_path}")
            payload_name = "database.sqlite"
            payload_path = tmp / payload_name
            src_conn = sqlite3.connect(str(src_path))
            dst_conn = sqlite3.connect(str(payload_path))
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
            snap_engine = create_db_engine(f"sqlite:///{payload_path}")
            try:
                counts = _row_counts(snap_engine)
            finally:
                snap_engine.dispose()

        manifest_data: dict[str, Any] = {
            "format_version": FORMAT_VERSION,
            "dialect": dialect,
            "alembic_revision": revision,
            "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "payload_name": payload_name,
            "payload_size": payload_path.stat().st_size,
            "payload_sha256": _sha256(payload_path),
            "row_counts": counts,
        }
        manifest_path = tmp / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest_data, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        # Build the compressed archive inside the private temp dir, optionally encrypt it,
        # then write atomically with mode 0600 to `output_path`.
        tar_path = tmp / "archive.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tar:
            tar.add(manifest_path, arcname="manifest.json")
            tar.add(payload_path, arcname=payload_name)

        encrypted = encryption_key is not None
        key_version = encryption_key[0] if encryption_key is not None else None
        staged = output_path.with_suffix(output_path.suffix + ".tmp")
        try:
            if encryption_key is not None:
                version, dek = encryption_key
                ciphertext = encrypt_bytes(
                    tar_path.read_bytes(), dek, version, aad=BACKUP_ENVELOPE_AAD
                )
                staged.write_bytes(ciphertext)
            else:
                shutil.copyfile(tar_path, staged)
            os.chmod(staged, 0o600)
            os.replace(staged, output_path)
        except Exception:
            staged.unlink(missing_ok=True)
            raise

    manifest = BackupManifest(
        format_version=FORMAT_VERSION,
        dialect=dialect,
        alembic_revision=revision,
        created_at=str(manifest_data["created_at"]),
        payload_name=payload_name,
        payload_size=int(manifest_data["payload_size"]),
        payload_sha256=str(manifest_data["payload_sha256"]),
        row_counts=counts,
        encrypted=encrypted,
        key_version=key_version,
    )
    log.info(
        "backup_created",
        database=redact_db_url(db_url),
        dialect=dialect,
        revision=revision,
        rows=sum(counts.values()),
        encrypted=encrypted,
        key_version=key_version,
    )
    return manifest


def _extract_and_verify(
    archive_path: Path,
    dest_dir: Path,
    *,
    decryption_keys: Mapping[int, bytes] | None = None,
) -> tuple[BackupManifest, Path]:
    if not archive_path.is_file():
        raise BackupError(f"Backup file not found: {archive_path}")

    encrypted = is_encrypted_backup(archive_path)
    key_version: int | None = None
    tar_source = archive_path
    if encrypted:
        if not decryption_keys:
            raise BackupError(
                "Backup archive is encrypted; provide decryption keys to verify or restore"
            )
        raw_blob = archive_path.read_bytes()
        key_version = binary_envelope_version(raw_blob)
        try:
            plaintext = decrypt_bytes(raw_blob, decryption_keys, aad=BACKUP_ENVELOPE_AAD)
        except ValueError as error:
            raise BackupError(f"Backup decryption failed: {error}") from None
        tar_source = dest_dir / "_decrypted.tar.gz"
        tar_source.write_bytes(plaintext)
        os.chmod(tar_source, 0o600)

    try:
        with tarfile.open(tar_source, "r:gz") as tar:
            members = tar.getmembers()
            names = {m.name for m in members}
            for member in members:
                if not member.isfile() or member.name not in _ALLOWED_MEMBERS:
                    raise BackupError(f"Backup archive contains an unexpected entry: {member.name}")
            if "manifest.json" not in names:
                raise BackupError("Backup archive is missing manifest.json")
            for member in members:
                src = tar.extractfile(member)
                if src is None:
                    raise BackupError(f"Backup archive entry could not be read: {member.name}")
                with src, (dest_dir / member.name).open("wb") as out:
                    shutil.copyfileobj(src, out)
    except (tarfile.TarError, EOFError, OSError) as error:
        raise BackupError(f"Backup archive is damaged or incomplete: {error}") from None

    try:
        raw: dict[str, Any] = json.loads((dest_dir / "manifest.json").read_text(encoding="utf-8"))
        manifest = BackupManifest(
            format_version=int(raw["format_version"]),
            dialect=str(raw["dialect"]),
            alembic_revision=raw.get("alembic_revision"),
            created_at=str(raw["created_at"]),
            payload_name=str(raw["payload_name"]),
            payload_size=int(raw["payload_size"]),
            payload_sha256=str(raw["payload_sha256"]),
            row_counts={str(k): int(v) for k, v in dict(raw["row_counts"]).items()},
            encrypted=encrypted,
            key_version=key_version,
        )
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise BackupError(f"Backup manifest is damaged: {error}") from None

    if manifest.format_version != FORMAT_VERSION:
        raise BackupError(f"Unsupported backup format version: {manifest.format_version}")
    if manifest.payload_name not in ("snapshot.jsonl", "database.sqlite"):
        raise BackupError(f"Invalid backup payload name: {manifest.payload_name}")

    payload = dest_dir / manifest.payload_name
    if not payload.is_file():
        raise BackupError(f"Backup archive is missing payload: {manifest.payload_name}")
    actual_size = payload.stat().st_size
    if actual_size != manifest.payload_size:
        raise BackupError(
            f"Backup payload size mismatch (expected {manifest.payload_size}, got {actual_size})"
        )
    actual_hash = _sha256(payload)
    if actual_hash != manifest.payload_sha256:
        raise BackupError("Backup payload checksum does not match manifest (file is damaged)")

    if manifest.dialect == "sqlite":
        try:
            conn = sqlite3.connect(str(payload))
            try:
                check = conn.execute("PRAGMA integrity_check").fetchone()
            finally:
                conn.close()
        except sqlite3.DatabaseError as error:
            raise BackupError(f"SQLite backup payload is corrupt: {error}") from None
        if not check or check[0] != "ok":
            raise BackupError("SQLite backup failed integrity_check")

    return manifest, payload


def verify_backup(
    archive_path: Path,
    *,
    decryption_keys: Mapping[int, bytes] | None = None,
) -> BackupManifest:
    """Validate archive structure, payload byte length, and SHA-256 digest without restoring."""
    with tempfile.TemporaryDirectory(prefix="trustgrid-verify-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        manifest, _payload = _extract_and_verify(
            Path(archive_path), Path(tmp_dir), decryption_keys=decryption_keys
        )
        return manifest


def _restore_pg_snapshot(target_db_url: str, manifest: BackupManifest, payload: Path) -> None:
    engine = create_db_engine(target_db_url)
    try:
        existing = inspect(engine).get_table_names()
    finally:
        engine.dispose()
    if existing:
        raise BackupError("Target PostgreSQL database is not empty; restore into an empty database")

    upgrade(target_db_url, manifest.alembic_revision or "head")

    # Group rows per table (preserving order) while validating JSON before opening the write txn.
    by_table: dict[str, list[dict[str, Any]]] = {t.name: [] for t in Base.metadata.sorted_tables}
    try:
        with payload.open("r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                entry = json.loads(line)
                tname = str(entry["t"])
                if tname not in by_table:
                    raise BackupError(f"Unknown table in backup payload: {tname}")
                by_table[tname].append(_deserialize_row(Base.metadata.tables[tname], entry["r"]))
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
        raise BackupError(f"Backup snapshot payload is damaged: {error}") from None

    engine = create_db_engine(target_db_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(f"SELECT set_config('{RLS_SETTING}', :org, true)"),
                {"org": ALL_ORGANIZATIONS},
            )
            conn.execute(Base.metadata.tables["organizations"].delete())
            for table in Base.metadata.sorted_tables:
                rows = by_table[table.name]
                for start in range(0, len(rows), _INSERT_CHUNK):
                    conn.execute(insert(table), rows[start : start + _INSERT_CHUNK])
            audit_max = conn.scalar(text("SELECT MAX(seq) FROM audit_log"))
            if audit_max is not None:
                conn.execute(
                    text("SELECT setval(pg_get_serial_sequence('audit_log', 'seq'), :val, true)"),
                    {"val": int(audit_max)},
                )
            events_max = conn.scalar(text("SELECT MAX(seq) FROM events"))
            if events_max is not None:
                conn.execute(
                    text("SELECT setval('events_seq_seq', :val, true)"),
                    {"val": int(events_max)},
                )
    finally:
        engine.dispose()


def restore_backup(
    archive_path: Path,
    target_db_url: str,
    *,
    decryption_keys: Mapping[int, bytes] | None = None,
) -> BackupManifest:
    """Verify `archive_path` first, then restore it into an empty `target_db_url`."""
    parsed = normalize_db_url(target_db_url)
    target_dialect = parsed.get_backend_name()
    if target_dialect not in ("postgresql", "sqlite"):
        raise BackupError(f"Unsupported target database dialect: {target_dialect}")

    with tempfile.TemporaryDirectory(prefix="trustgrid-restore-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        manifest, payload = _extract_and_verify(
            Path(archive_path), Path(tmp_dir), decryption_keys=decryption_keys
        )

        if manifest.dialect != target_dialect:
            raise BackupError(
                f"Backup dialect ({manifest.dialect}) does not match target ({target_dialect})"
            )

        if target_dialect == "postgresql":
            _restore_pg_snapshot(target_db_url, manifest, payload)
        else:
            if parsed.database in (None, "", ":memory:"):
                raise BackupError("Cannot restore into an in-memory SQLite database")
            dst_path = Path(str(parsed.database))
            if dst_path.exists() and dst_path.stat().st_size > 0:
                engine = create_db_engine(target_db_url)
                try:
                    existing = inspect(engine).get_table_names()
                finally:
                    engine.dispose()
                if existing:
                    raise BackupError(
                        "Target SQLite database is not empty; restore into an empty database"
                    )
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            staged = dst_path.with_suffix(dst_path.suffix + ".restore.tmp")
            try:
                shutil.copy2(payload, staged)
                os.chmod(staged, 0o600)
                os.replace(staged, dst_path)
                for suffix in ("-wal", "-shm"):
                    Path(f"{dst_path}{suffix}").unlink(missing_ok=True)
            except Exception:
                staged.unlink(missing_ok=True)
                raise

        engine = create_db_engine(target_db_url)
        try:
            restored_counts = _row_counts(engine)
        finally:
            engine.dispose()
        mismatches = [
            f"{table}: expected {expected}, got {restored_counts.get(table)}"
            for table, expected in manifest.row_counts.items()
            if restored_counts.get(table) != expected
        ]
        if mismatches:
            raise BackupError("Restored row count verification failed: " + "; ".join(mismatches))

    log.info(
        "backup_restored",
        database=redact_db_url(target_db_url),
        dialect=target_dialect,
        revision=manifest.alembic_revision,
        rows=sum(manifest.row_counts.values()),
    )
    return manifest


def verify_restore(
    archive_path: Path,
    *,
    decryption_keys: Mapping[int, bytes] | None = None,
    pg_admin_url: str | None = None,
) -> BackupManifest:
    """Restore ``archive_path`` into a throwaway database, verify revision & rows, and clean up.

    For SQLite backups this restores into a private temporary file. For PostgreSQL backups this
    creates a temporary database on the server named by ``pg_admin_url``, restores into it, checks
    Alembic revision + every table's row count, and drops the temporary database in ``finally``.
    """
    manifest = verify_backup(archive_path, decryption_keys=decryption_keys)
    if manifest.dialect == "sqlite":
        with tempfile.TemporaryDirectory(prefix="trustgrid-test-restore-") as tmp_dir:
            os.chmod(tmp_dir, 0o700)
            target_url = f"sqlite:///{Path(tmp_dir) / 'restored.db'}"
            restored = restore_backup(archive_path, target_url, decryption_keys=decryption_keys)
            rev = current_revision(target_url)
            if manifest.alembic_revision and rev != manifest.alembic_revision:
                raise BackupError(
                    f"Restored revision mismatch: expected {manifest.alembic_revision}, got {rev}"
                )
            return restored

    if manifest.dialect == "postgresql":
        if not pg_admin_url:
            raise BackupError(
                "Automated PostgreSQL restore test requires a PostgreSQL admin connection URL"
            )
        base_url = make_url(normalize_db_url(pg_admin_url).render_as_string(hide_password=False))
        temp_db = f"tg_restore_test_{uuid4().hex[:12]}"
        admin_url = base_url.set(database="postgres")
        temp_url = base_url.set(database=temp_db)
        admin_engine = create_db_engine(admin_url.render_as_string(hide_password=False))
        try:
            with admin_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                conn.execute(text(f'CREATE DATABASE "{temp_db}"'))
            try:
                target_str = temp_url.render_as_string(hide_password=False)
                restored = restore_backup(archive_path, target_str, decryption_keys=decryption_keys)
                rev = current_revision(target_str)
                if manifest.alembic_revision and rev != manifest.alembic_revision:
                    raise BackupError(
                        f"Restored revision mismatch: expected {manifest.alembic_revision}, "
                        f"got {rev}"
                    )
                return restored
            finally:
                with admin_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                    conn.execute(text(f'DROP DATABASE IF EXISTS "{temp_db}" WITH (FORCE)'))
        finally:
            admin_engine.dispose()

    raise BackupError(f"Unsupported backup dialect for restore test: {manifest.dialect}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="trustgrid.db.backup", description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)

    p_create = sub.add_parser("create", help="Create a verified backup archive")
    p_create.add_argument("--out", required=True, type=Path, help="Output .tgbackup path")
    p_create.add_argument("--db-url", default=os.environ.get("TRUSTGRID_DB_URL", DEFAULT_DB_URL))

    p_verify = sub.add_parser("verify", help="Verify backup integrity without restoring")
    p_verify.add_argument("--in", dest="archive", required=True, type=Path, help=".tgbackup path")

    p_restore = sub.add_parser("restore", help="Restore a verified backup into an empty database")
    p_restore.add_argument("--in", dest="archive", required=True, type=Path, help=".tgbackup path")
    p_restore.add_argument("--db-url", default=os.environ.get("TRUSTGRID_DB_URL", DEFAULT_DB_URL))

    args = parser.parse_args(argv)
    configure_logging(stream=sys.stderr)
    try:
        if args.action == "create":
            manifest = create_backup(args.db_url, args.out)
            print(  # noqa: T201
                f"backup created: {args.out} ({manifest.dialect}, "
                f"{sum(manifest.row_counts.values()):,} rows)"
            )
        elif args.action == "verify":
            manifest = verify_backup(args.archive)
            print(  # noqa: T201
                f"backup ok: {args.archive} ({manifest.dialect}, "
                f"{sum(manifest.row_counts.values()):,} rows)"
            )
        elif args.action == "restore":
            manifest = restore_backup(args.archive, args.db_url)
            print(  # noqa: T201
                f"backup restored: {sum(manifest.row_counts.values()):,} rows "
                f"({manifest.dialect}, revision {manifest.alembic_revision})"
            )
    except BackupError as error:
        print(f"error: {error}", file=sys.stderr)  # noqa: T201
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
