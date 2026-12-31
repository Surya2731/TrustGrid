"""IDN-02: the list of sanctioned sources is read and checked like any other setting."""

import pytest
from pydantic import ValidationError

from helpers import make_settings


def test_idn_02_there_are_no_sanctioned_sources_by_default() -> None:
    assert make_settings().sanctioned_sources == []


def test_idn_02_a_comma_separated_environment_value_is_split_and_lowercased(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRUSTGRID_SANCTIONED_SOURCES", " AD, entra ,hr ,, ")
    from trustgrid.core.config import Settings

    settings = Settings(_env_file=None, jwt_secret="x" * 40, db_url="sqlite://")
    assert settings.sanctioned_sources == ["ad", "entra", "hr"]


def test_idn_02_duplicates_are_removed_keeping_order() -> None:
    assert make_settings(sanctioned_sources=["ad", "hr", "AD"]).sanctioned_sources == ["ad", "hr"]


@pytest.mark.parametrize("bad", ["bad tag", "x" * 65, "-lead", "a/b", "semi;colon", "é"])
def test_idn_02_a_source_tag_must_have_the_same_shape_as_at_import(bad: str) -> None:
    with pytest.raises(ValidationError, match="sanctioned"):
        make_settings(sanctioned_sources=[bad])
