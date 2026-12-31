"""FND-11: real-data mode refuses configurations that could let personal data leave the machine."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from helpers import make_settings
from trustgrid.core.config import get_settings
from trustgrid.core.errors import ConfigError, ExternalCallsDisabledError
from trustgrid.core.network import require_external_calls


def real_settings(tmp_path: Path, **overrides: object):  # noqa: ANN201
    data = tmp_path / "data"
    values = {"real_data_mode": True, "data_dir": data, "db_url": f"sqlite:///{data / 't.db'}"}
    values.update(overrides)
    return make_settings(**values)


def test_fnd_11_real_data_mode_is_off_by_default() -> None:
    assert make_settings().real_data_mode is False


def test_fnd_11_a_local_database_inside_the_data_directory_is_accepted(tmp_path: Path) -> None:
    assert real_settings(tmp_path).real_data_mode is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "sqlite://",  # in memory: nothing is kept, and tests would hide mistakes
        "sqlite:///:memory:",
        "postgresql://u:p@db.example.com/trustgrid",  # not local
    ],
)
def test_fnd_11_real_data_mode_needs_a_local_database_file(tmp_path: Path, bad_url: str) -> None:
    with pytest.raises(ValidationError, match="database"):
        real_settings(tmp_path, db_url=bad_url)


def test_fnd_11_the_database_must_sit_inside_the_data_directory(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="data_dir|data directory"):
        real_settings(tmp_path, db_url=f"sqlite:///{tmp_path / 'elsewhere.db'}")


def test_fnd_11_a_path_that_climbs_out_of_the_data_directory_is_refused(tmp_path: Path) -> None:
    sneaky = f"sqlite:///{tmp_path / 'data' / '..' / 'outside.db'}"
    with pytest.raises(ValidationError, match="data directory"):
        real_settings(tmp_path, db_url=sneaky)


def test_fnd_11_real_data_mode_refuses_outbound_calls(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="external"):
        real_settings(tmp_path, allow_external_calls=True)


def test_fnd_11_outbound_calls_may_be_enabled_when_not_in_real_data_mode() -> None:
    assert make_settings(allow_external_calls=True).allow_external_calls is True


def test_fnd_11_the_error_names_the_setting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", "x" * 40)
    monkeypatch.setenv("TRUSTGRID_REAL_DATA_MODE", "true")
    monkeypatch.setenv("TRUSTGRID_DB_URL", "sqlite://")
    monkeypatch.setenv("TRUSTGRID_DATA_DIR", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ConfigError) as caught:
        get_settings()
    assert "TRUSTGRID_REAL_DATA_MODE" in str(caught.value)


# The outbound-call guard ------------------------------------------------------------------------
def test_fnd_11_outbound_calls_are_refused_by_default() -> None:
    with pytest.raises(ExternalCallsDisabledError, match="threat feed"):
        require_external_calls(make_settings(), "threat feed")


def test_fnd_11_outbound_calls_pass_the_guard_only_when_enabled() -> None:
    require_external_calls(make_settings(allow_external_calls=True), "threat feed")
