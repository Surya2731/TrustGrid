"""Helpers for integration tests running against a local PostgreSQL server (Phase 1)."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import uuid4

import psycopg
import pytest

DEFAULT_PG_ADMIN_URL = "postgresql://postgres@/postgres?host=/tmp&port=5432"


def pg_admin_url() -> str:
    return os.environ.get("TRUSTGRID_PG_ADMIN_URL", DEFAULT_PG_ADMIN_URL)


def pg_available() -> bool:
    try:
        with psycopg.connect(pg_admin_url(), connect_timeout=2) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:
        return False


def _db_url_for(db_name: str, *, user: str | None = None, password: str | None = None) -> str:
    admin = pg_admin_url()
    # Replace database segment while preserving query params (e.g. ?host=/tmp&port=5432).
    base, sep, query = admin.partition("?")
    prefix, _, _old_db = base.rpartition("/")
    if user is not None:
        scheme, _, rest = prefix.partition("://")
        _creds, at, hostpart = rest.rpartition("@")
        auth = f"{user}:{password}" if password else user
        prefix = f"{scheme}://{auth}@{hostpart if at else rest}"
    url = f"{prefix}/{db_name}"
    return f"{url}?{query}" if sep else url


@contextmanager
def temporary_pg_database(prefix: str = "tg_test") -> Iterator[tuple[str, str]]:
    """Create a throwaway PostgreSQL database and drop it on exit. Yields (db_name, db_url)."""
    if not pg_available():
        pytest.skip("local PostgreSQL server is not reachable")
    name = f"{prefix}_{uuid4().hex[:12]}"
    with psycopg.connect(pg_admin_url(), autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    try:
        yield name, _db_url_for(name)
    finally:
        with psycopg.connect(pg_admin_url(), autocommit=True) as conn:
            conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = %s AND pid <> pg_backend_pid()",
                (name,),
            )
            conn.execute(f'DROP DATABASE IF EXISTS "{name}"')


def pg_url_as_role(db_name: str, role: str, password: str) -> str:
    return _db_url_for(db_name, user=role, password=password)
