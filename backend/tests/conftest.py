"""Shared pytest configuration.

Tests are marked automatically from the folder they live in
(tests/unit -> unit, tests/api -> api, ...), so `pytest -m unit` works.
"""

import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
from argon2 import PasswordHasher

from helpers import make_settings
from trustgrid.auth import passwords
from trustgrid.core.logging import configure_logging

_FOLDER_MARKERS = {"unit", "integration", "api", "security", "performance", "contract"}


# Nearly every API test hashes and checks a few passwords, and the real cost is meant to be slow.
# Tests use the same algorithm at a low cost; test_fnd_04 checks the cost the product uses.
PRODUCT_HASHER = passwords._hasher
passwords._hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        for part in Path(str(item.fspath)).parts:
            if part in _FOLDER_MARKERS:
                item.add_marker(getattr(pytest.mark, part))


def pytest_sessionfinish() -> None:
    """Remove the data folder that make_settings gives apps which name none of their own."""
    shutil.rmtree(make_settings().data_dir, ignore_errors=True)


@pytest.fixture(autouse=True)
def restore_default_logging() -> Iterator[None]:
    """Tests redirect logs to a StringIO; put logging back so no test inherits a closed stream."""
    yield
    configure_logging()
