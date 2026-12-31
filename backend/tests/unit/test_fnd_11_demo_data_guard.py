"""FND-11: demo data is never loaded into a database that holds real data."""

from pathlib import Path

import pytest

from trustgrid.datagen.cli import main
from trustgrid.db.migrate import upgrade


def test_fnd_11_seeding_is_refused_in_real_data_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    url = f"sqlite:///{tmp_path / 'r.db'}"
    upgrade(url)
    monkeypatch.setenv("TRUSTGRID_REAL_DATA_MODE", "true")
    assert main(["--seed", "1", "--profile", "small", "--load", "--db-url", url]) == 1
    assert "real-data mode" in capsys.readouterr().err
    # Nothing was loaded.
    monkeypatch.setenv("TRUSTGRID_REAL_DATA_MODE", "false")
    assert main(["--seed", "1", "--profile", "small", "--load", "--db-url", url]) == 0


def test_fnd_11_generating_without_loading_is_allowed_in_real_data_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRUSTGRID_REAL_DATA_MODE", "true")
    assert main(["--seed", "1", "--profile", "small"]) == 0
