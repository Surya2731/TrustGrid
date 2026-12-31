"""IDN-01: mapping real directory exports (Active Directory, Entra ID, AWS IAM) to identities."""

from datetime import UTC, datetime
from typing import Any

import pytest

from trustgrid.ingest.formats import FORMATS, get_format


def filetime(moment: datetime) -> str:
    """Active Directory timestamps: 100-nanosecond steps since 1601-01-01."""
    return str((int(moment.timestamp()) + 11_644_473_600) * 10_000_000)


AD_USER = {
    "SamAccountName": "jdoe",
    "DisplayName": "John Doe",
    "Enabled": "True",
    "LastLogonDate": "2026-03-01T08:00:00Z",
    "ManagedBy": "",
    "Department": "Sales",
    "Description": "Sales rep",
    "DistinguishedName": "CN=John Doe,OU=Users,DC=corp,DC=local",
    "ObjectGUID": "11111111-2222-3333-4444-555555555555",
    "userAccountControl": "512",
    "MemberOf": "CN=Sales,OU=Groups,DC=corp,DC=local",
}


def test_idn_01_every_format_is_registered() -> None:
    assert set(FORMATS) == {"generic", "active_directory", "entra_id", "aws_iam"}
    assert get_format("generic").default_source is None
    with pytest.raises(KeyError):
        get_format("ldap")


def test_idn_01_format_capabilities() -> None:
    assert get_format("active_directory").file_formats == {"csv", "json"}
    assert get_format("entra_id").file_formats == {"json"}
    assert get_format("aws_iam").file_formats == {"csv"}
    assert get_format("entra_id").json_unwrap == "value"
    assert get_format("active_directory").required_columns == ("SamAccountName",)
    assert get_format("aws_iam").required_columns == ("user", "arn")


def test_idn_01_generic_format_changes_nothing() -> None:
    row = {"source": "idp", "external_id": "1", "name": "A", "color": "red"}
    assert get_format("generic").transform(row, "idp") == row


# Active Directory -----------------------------------------------------------------------------
def test_idn_01_ad_user_maps_to_canonical_fields() -> None:
    out = get_format("active_directory").transform(AD_USER, "ad")
    assert out["source"] == "ad"
    assert out["external_id"] == "jdoe"
    assert out["name"] == "John Doe"
    assert out["enabled"] == "True"
    assert out["last_login"] == "2026-03-01T08:00:00Z"
    assert out["owner"] == ""


def test_idn_01_ad_unmapped_fields_are_kept_for_later_checks() -> None:
    out = get_format("active_directory").transform(AD_USER, "ad")
    for key in (
        "Department",
        "Description",
        "DistinguishedName",
        "ObjectGUID",
        "MemberOf",
        "userAccountControl",
    ):
        assert out[key] == AD_USER[key]
    for consumed in ("SamAccountName", "DisplayName", "Enabled", "LastLogonDate", "ManagedBy"):
        assert consumed not in out


def test_idn_01_ad_keys_are_case_insensitive() -> None:
    out = get_format("active_directory").transform(
        {"samaccountname": "x", "displayname": "X", "ENABLED": "False"}, "ad"
    )
    assert (out["external_id"], out["name"], out["enabled"]) == ("x", "X", "False")


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ({"SamAccountName": "s", "DisplayName": "", "Name": "From Name", "CN": "cn"}, "From Name"),
        ({"SamAccountName": "s", "DisplayName": "", "Name": "", "CN": "From CN"}, "From CN"),
        ({"SamAccountName": "s", "DisplayName": "", "Name": "", "CN": ""}, "s"),
    ],
)
def test_idn_01_ad_name_falls_back(record: dict[str, Any], expected: str) -> None:
    assert get_format("active_directory").transform(record, "ad")["name"] == expected


@pytest.mark.parametrize(
    ("uac", "enabled"), [("512", True), ("514", False), ("66050", False), ("66048", True)]
)
def test_idn_01_ad_enabled_comes_from_user_account_control_when_needed(
    uac: str, enabled: bool
) -> None:
    out = get_format("active_directory").transform(
        {"SamAccountName": "s", "userAccountControl": uac}, "ad"
    )
    assert out["enabled"] is enabled


def test_idn_01_ad_explicit_enabled_wins_over_user_account_control() -> None:
    out = get_format("active_directory").transform(
        {"SamAccountName": "s", "Enabled": "False", "userAccountControl": "512"}, "ad"
    )
    assert out["enabled"] == "False"


def test_idn_01_ad_last_logon_from_a_filetime_number() -> None:
    moment = datetime(2026, 3, 1, 8, 0, tzinfo=UTC)
    out = get_format("active_directory").transform(
        {"SamAccountName": "s", "lastLogonTimestamp": filetime(moment)}, "ad"
    )
    assert datetime.fromisoformat(out["last_login"]) == moment


@pytest.mark.parametrize("never", ["0", "9223372036854775807", ""])
def test_idn_01_ad_a_filetime_that_means_never_is_empty(never: str) -> None:
    out = get_format("active_directory").transform(
        {"SamAccountName": "s", "lastLogonTimestamp": never}, "ad"
    )
    assert out["last_login"] in (None, "")


def test_idn_01_ad_last_logon_date_wins_over_the_timestamp() -> None:
    out = get_format("active_directory").transform(
        {
            "SamAccountName": "s",
            "LastLogonDate": "2026-03-01T08:00:00Z",
            "lastLogonTimestamp": filetime(datetime(2020, 1, 1, tzinfo=UTC)),
        },
        "ad",
    )
    assert out["last_login"] == "2026-03-01T08:00:00Z"


def test_idn_01_ad_unreadable_dates_pass_through_so_the_row_reports_them() -> None:
    out = get_format("active_directory").transform(
        {"SamAccountName": "s", "LastLogonDate": "3/1/2026 8:00:00 AM"}, "ad"
    )
    assert out["last_login"] == "3/1/2026 8:00:00 AM"
    out = get_format("active_directory").transform(
        {"SamAccountName": "s", "lastLogonTimestamp": "garbage"}, "ad"
    )
    assert out["last_login"] == "garbage"


def test_idn_01_ad_managed_by_becomes_the_owner() -> None:
    out = get_format("active_directory").transform(
        {"SamAccountName": "s", "ManagedBy": "CN=Ops,DC=corp"}, "ad"
    )
    assert out["owner"] == "CN=Ops,DC=corp"


def test_idn_01_a_column_named_like_a_canonical_field_is_renamed_not_lost() -> None:
    out = get_format("active_directory").transform(
        {"SamAccountName": "s", "owner": "someone", "source": "x"}, "ad"
    )
    assert out["source"] == "ad"
    assert out["src_owner"] == "someone"
    assert out["src_source"] == "x"


# Entra ID -------------------------------------------------------------------------------------
ENTRA_USER = {
    "id": "aaaaaaaa-0000-0000-0000-000000000001",
    "displayName": "Alice Smith",
    "userPrincipalName": "alice@corp.example",
    "accountEnabled": True,
    "userType": "Member",
    "department": "Eng",
    "signInActivity": {"lastSignInDateTime": "2026-03-01T08:00:00Z"},
}
ENTRA_SP = {
    "id": "bbbbbbbb-0000-0000-0000-000000000002",
    "displayName": "Sync App",
    "appId": "cccccccc-0000-0000-0000-000000000003",
    "servicePrincipalType": "Application",
    "accountEnabled": True,
}


def test_idn_01_entra_user_is_a_human_with_a_last_sign_in() -> None:
    out = get_format("entra_id").transform(ENTRA_USER, "entra")
    assert out["source"] == "entra"
    assert out["external_id"] == ENTRA_USER["id"]
    assert out["name"] == "Alice Smith"
    assert out["identity_class"] == "human"
    assert out["enabled"] is True
    assert out["last_login"] == "2026-03-01T08:00:00Z"
    assert out["userPrincipalName"] == "alice@corp.example"
    assert out["department"] == "Eng"
    assert out["signInActivity"] == {"lastSignInDateTime": "2026-03-01T08:00:00Z"}


def test_idn_01_entra_service_principal_is_a_machine() -> None:
    out = get_format("entra_id").transform(ENTRA_SP, "entra")
    assert out["identity_class"] == "machine"
    assert out["appId"] == ENTRA_SP["appId"]
    assert "last_login" not in out


def test_idn_01_entra_disabled_guest() -> None:
    out = get_format("entra_id").transform(
        {**ENTRA_USER, "accountEnabled": False, "userType": "Guest"}, "entra"
    )
    assert out["enabled"] is False
    assert out["userType"] == "Guest"
    assert out["identity_class"] == "human"


def test_idn_01_entra_missing_values_are_left_out_not_invented() -> None:
    out = get_format("entra_id").transform({"id": "x", "userPrincipalName": "u@c.example"}, "entra")
    assert "enabled" not in out
    assert "last_login" not in out
    assert out["name"] == "u@c.example"  # falls back to the sign-in name


def test_idn_01_entra_an_object_that_is_neither_user_nor_app_gets_no_class_guess() -> None:
    out = get_format("entra_id").transform({"id": "x", "displayName": "Mystery"}, "entra")
    assert "identity_class" not in out


# AWS IAM --------------------------------------------------------------------------------------
AWS_ALICE = {
    "user": "alice",
    "arn": "arn:aws:iam::123456789012:user/alice",
    "user_creation_time": "2021-05-01T00:00:00+00:00",
    "password_enabled": "true",
    "password_last_used": "2026-03-01T08:00:00+00:00",
    "mfa_active": "true",
    "access_key_1_active": "true",
    "access_key_1_last_rotated": "2025-06-01T00:00:00+00:00",
    "access_key_1_last_used_date": "2026-02-20T00:00:00+00:00",
    "access_key_2_active": "false",
    "access_key_2_last_used_date": "N/A",
}


def test_idn_01_aws_user_maps_to_canonical_fields() -> None:
    out = get_format("aws_iam").transform(AWS_ALICE, "aws")
    assert out["source"] == "aws"
    assert out["external_id"] == "arn:aws:iam::123456789012:user/alice"
    assert out["name"] == "alice"
    assert out["last_login"] == "2026-03-01T08:00:00+00:00"
    assert "enabled" not in out  # IAM has no disabled state
    assert out["account_created"] == "2021-05-01T00:00:00+00:00"  # IDN-03
    assert "user_creation_time" not in out
    for key in ("password_enabled", "mfa_active", "access_key_1_active"):
        assert out[key] == AWS_ALICE[key]


def test_idn_01_aws_last_activity_includes_access_key_use() -> None:
    bot = {
        **AWS_ALICE,
        "user": "ci-bot",
        "password_last_used": "N/A",
        "access_key_1_last_used_date": "2026-03-02T09:30:00+00:00",
    }
    assert get_format("aws_iam").transform(bot, "aws")["last_login"] == "2026-03-02T09:30:00+00:00"


@pytest.mark.parametrize("nothing", ["N/A", "no_information", "not_supported", ""])
def test_idn_01_aws_placeholders_mean_no_activity(nothing: str) -> None:
    record = {**AWS_ALICE, "password_last_used": nothing, "access_key_1_last_used_date": nothing}
    assert get_format("aws_iam").transform(record, "aws")["last_login"] in (None, "")


def test_idn_01_aws_the_root_account_is_kept_as_an_ordinary_row() -> None:
    root = {**AWS_ALICE, "user": "<root_account>", "arn": "arn:aws:iam::123456789012:root"}
    out = get_format("aws_iam").transform(root, "aws")
    assert out["name"] == "<root_account>"
    assert "identity_class" not in out
