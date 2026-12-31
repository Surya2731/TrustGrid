"""FND-02: typed, environment-based configuration with safe defaults."""

import os
from pathlib import Path

import pytest

from trustgrid.core.config import get_settings
from trustgrid.core.errors import ConfigError

GOOD_SECRET = "unit-test-secret-0123456789-abcdefghij"  # noqa: S105


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Start every test with no TRUSTGRID_* variables and no .env file in the cwd."""
    for name in [k for k in os.environ if k.startswith("TRUSTGRID_")]:
        monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


def test_fnd_02_loads_settings_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", GOOD_SECRET)
    monkeypatch.setenv("TRUSTGRID_DB_URL", "sqlite:///./other.db")

    settings = get_settings()

    assert settings.db_url == "sqlite:///./other.db"


def test_fnd_02_missing_required_secret_fails_fast() -> None:
    with pytest.raises(ConfigError) as error:
        get_settings()

    assert "TRUSTGRID_JWT_SECRET" in str(error.value)


def test_fnd_02_defaults_are_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", GOOD_SECRET)

    settings = get_settings()

    assert settings.debug is False
    assert "*" not in settings.allowed_origins
    assert settings.action_mode == "dry_run"
    assert settings.enable_live_actions is False
    assert settings.allow_external_calls is False
    assert settings.access_token_minutes == 15
    assert settings.stale_days == 60
    assert settings.key_max_age_days == 90


def test_fnd_02_wildcard_cors_origin_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", GOOD_SECRET)
    monkeypatch.setenv("TRUSTGRID_ALLOWED_ORIGINS", "*")

    with pytest.raises(ConfigError) as error:
        get_settings()

    assert "TRUSTGRID_ALLOWED_ORIGINS" in str(error.value)


def test_fnd_02_origins_are_read_from_a_comma_separated_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", GOOD_SECRET)
    monkeypatch.setenv("TRUSTGRID_ALLOWED_ORIGINS", "http://a.test, http://b.test")

    settings = get_settings()

    assert settings.allowed_origins == ["http://a.test", "http://b.test"]


def test_fnd_02_short_secret_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", "too-short")

    with pytest.raises(ConfigError) as error:
        get_settings()

    assert "TRUSTGRID_JWT_SECRET" in str(error.value)
    assert "too-short" not in str(error.value)


def test_fnd_02_secret_does_not_appear_in_printed_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", GOOD_SECRET)

    settings = get_settings()

    assert GOOD_SECRET not in repr(settings)
    assert GOOD_SECRET not in str(settings)


SSO = {
    "TRUSTGRID_SSO_ISSUER": "https://login.example.test",
    "TRUSTGRID_SSO_CLIENT_ID": "trustgrid",
    "TRUSTGRID_SSO_CLIENT_SECRET": "a-made-up-client-secret",
}


@pytest.mark.parametrize(
    ("extra", "named"),
    [
        ({"TRUSTGRID_SSO_ISSUER": "http://login.example.test"}, "sso_issuer must start with"),
        ({"TRUSTGRID_SSO_ROLE_MAP": "Buyers=customer"}, "SSO_ROLE_MAP"),
        ({"TRUSTGRID_SSO_ROLE_MAP": "just-a-group"}, "SSO_ROLE_MAP"),
        # nobody could sign in: the list of emergency accounts is empty, or sign-on is off
        ({"TRUSTGRID_SSO_ENFORCED": "true"}, "sso_local_admins"),
        (
            {
                "TRUSTGRID_SSO_ENFORCED": "true",
                "TRUSTGRID_SSO_LOCAL_ADMINS": "break-glass@corp.example",
                "TRUSTGRID_ALLOW_EXTERNAL_CALLS": "false",
            },
            "allow_external_calls",
        ),
    ],
)
def test_fnd_16_a_bad_sign_on_setting_stops_the_start(
    monkeypatch: pytest.MonkeyPatch, extra: dict[str, str], named: str
) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", GOOD_SECRET)
    for name, value in {**SSO, "TRUSTGRID_ALLOW_EXTERNAL_CALLS": "true", **extra}.items():
        monkeypatch.setenv(name, value)

    with pytest.raises(ConfigError) as error:
        get_settings()

    assert named in str(error.value)
    assert SSO["TRUSTGRID_SSO_CLIENT_SECRET"] not in str(error.value)


def test_fnd_16_single_sign_on_is_off_until_calls_are_allowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRUSTGRID_JWT_SECRET", GOOD_SECRET)
    assert get_settings().sso_enabled is False
    for name, value in SSO.items():
        monkeypatch.setenv(name, value)
    assert get_settings().sso_enabled is False

    monkeypatch.setenv("TRUSTGRID_ALLOW_EXTERNAL_CALLS", "true")
    monkeypatch.setenv("TRUSTGRID_SSO_ROLE_MAP", "TG Admins=Admin, cn=soc=analyst")

    assert get_settings().sso_enabled is True
    assert get_settings().sso_role_map == {"TG Admins": "admin", "cn=soc": "analyst"}
