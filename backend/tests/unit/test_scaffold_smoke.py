"""Scaffolding check only. Real feature tests start with FND-01."""

import trustgrid


def test_scaffold_package_exposes_version() -> None:
    assert trustgrid.__version__ == "0.1.0"
