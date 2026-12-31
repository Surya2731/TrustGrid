"""TRM-01-T02: provider-specific scope names map to common risk categories."""

import pytest

from trustgrid.trustmap.scopes import (
    RISK_ORDER,
    describe,
    highest_risk,
    normalize_scope,
    normalize_scopes,
)

G = "https://www.googleapis.com/auth/"


@pytest.mark.parametrize(
    ("raw", "category", "access", "risk"),
    [
        # Google
        (G + "userinfo.email", "profile", "read", "low"),
        ("openid", "profile", "read", "low"),
        (G + "gmail.readonly", "mail", "read", "medium"),
        (G + "gmail.send", "mail", "write", "high"),
        (G + "gmail.modify", "mail", "write", "high"),
        ("https://mail.google.com/", "mail", "admin", "critical"),
        (G + "drive.readonly", "files", "read", "medium"),
        (G + "drive", "files", "write", "high"),
        (G + "drive.file", "files", "write", "medium"),
        (G + "admin.directory.user", "directory", "write", "high"),
        (G + "admin.directory.user.readonly", "directory", "read", "medium"),
        (G + "calendar.readonly", "calendar", "read", "low"),
        (G + "calendar", "calendar", "write", "medium"),
        (G + "cloud-platform", "cloud", "admin", "critical"),
        # Microsoft Graph
        ("User.Read", "profile", "read", "low"),
        ("offline_access", "offline", "read", "low"),
        ("Mail.Read", "mail", "read", "medium"),
        ("Mail.ReadWrite", "mail", "write", "high"),
        ("Mail.Send", "mail", "write", "high"),
        ("Files.Read.All", "files", "read", "medium"),
        ("Files.ReadWrite.All", "files", "write", "high"),
        ("Sites.FullControl.All", "files", "admin", "critical"),
        ("User.ReadWrite.All", "directory", "write", "high"),
        ("Group.Read.All", "directory", "read", "medium"),
        ("Directory.ReadWrite.All", "directory", "admin", "critical"),
        ("Application.ReadWrite.All", "cloud", "admin", "critical"),
        ("RoleManagement.ReadWrite.Directory", "directory", "admin", "critical"),
        # Slack
        ("identity.basic", "profile", "read", "low"),
        ("channels:read", "chat", "read", "medium"),
        ("chat:write", "chat", "write", "medium"),
        ("users:read", "directory", "read", "medium"),
        ("files:write", "files", "write", "high"),
        ("admin", "full_access", "admin", "critical"),
        # GitHub
        ("read:user", "profile", "read", "low"),
        ("user:email", "profile", "read", "low"),
        ("repo", "code", "write", "high"),
        ("workflow", "code", "write", "high"),
        ("read:org", "directory", "read", "medium"),
        ("admin:org", "directory", "admin", "critical"),
        ("delete_repo", "code", "admin", "critical"),
        # Salesforce
        ("refresh_token", "offline", "read", "low"),
        ("api", "data", "write", "medium"),
        ("full", "full_access", "admin", "critical"),
        # Generic names
        ("read:profile", "profile", "read", "low"),
        ("manage_users", "directory", "admin", "critical"),
        ("full_access", "full_access", "admin", "critical"),
        ("*", "full_access", "admin", "critical"),
        ("tickets:read", "data", "read", "low"),
        ("contacts.readwrite", "data", "write", "medium"),
    ],
)
def test_trm_01_t02_provider_scopes_map_to_common_categories(
    raw: str, category: str, access: str, risk: str
) -> None:
    result = normalize_scope(raw)
    assert (result.category, result.access, result.risk) == (category, access, risk)
    assert result.raw == raw


def test_trm_01_t02_matching_ignores_case_and_surrounding_blanks() -> None:
    assert normalize_scope("  MAIL.READWRITE ").risk == "high"
    assert normalize_scope("  MAIL.READWRITE ").raw == "  MAIL.READWRITE "


@pytest.mark.parametrize("raw", ["banana", "x-custom-7", "", "   "])
def test_trm_01_t02_a_scope_nobody_recognises_is_unknown_never_low(raw: str) -> None:
    result = normalize_scope(raw)
    assert (result.category, result.access, result.risk) == ("other", None, "unknown")
    assert "not recognised" in describe(result)


def test_trm_01_t02_every_scope_is_described_in_words() -> None:
    assert describe(normalize_scope("Mail.ReadWrite")) == "Read and change mail"
    assert describe(normalize_scope("Mail.Read")) == "Read mail"
    assert describe(normalize_scope("admin:org")) == "Full control of users and groups"
    assert describe(normalize_scope("offline_access")).startswith("Stays signed in")
    assert describe(normalize_scope("full_access")).startswith("Full access to everything")


def test_trm_01_t02_the_highest_known_risk_wins_and_unknown_does_not_hide_or_raise_it() -> None:
    scopes = normalize_scopes(["User.Read", "Mail.ReadWrite", "banana"])
    assert highest_risk(scopes) == "high"
    assert highest_risk(normalize_scopes(["User.Read", "banana"])) == "low"


def test_trm_01_t02_no_scopes_or_only_unknown_ones_is_unknown() -> None:
    assert highest_risk([]) == "unknown"
    assert highest_risk(normalize_scopes(["banana"])) == "unknown"


def test_trm_01_t02_risk_levels_are_ordered() -> None:
    assert RISK_ORDER == ("unknown", "low", "medium", "high", "critical")
