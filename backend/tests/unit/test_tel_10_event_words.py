"""What the rules of TEL-10 and PLT-04 need from the vendor logs: the fields they read, and one word
for the same thing whichever vendor logged it."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from trustgrid.ingest.logs import parse_logs
from trustgrid.ingest.normalize import Rejected, actor_type, normalize
from trustgrid.schemas.event import ActorType, Event

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
WHEN = "2026-12-24T09:00:00.000Z"


def one(parser: str, item: dict[str, Any] | str) -> Event:
    data = item if isinstance(item, str) else json.dumps(item)
    (record,) = parse_logs(parser, data.encode()).records
    found = normalize(record, parser=parser, source_id="s", organization_id="o", now=NOW)
    assert isinstance(found, Event), found
    return found


def okta(kind: str, **more: Any) -> dict[str, Any]:
    return {
        "uuid": "u-1",
        "published": WHEN,
        "eventType": kind,
        "actor": {"id": "00u1", "type": "User", "alternateId": "ann@corp.example"},
        "outcome": {"result": "SUCCESS"},
        **more,
    }


def entra(name: str, target: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "a-1",
        "activityDisplayName": name,
        "activityDateTime": WHEN,
        "result": "success",
        "initiatedBy": {"user": {"id": "it-1", "userPrincipalName": "it@corp.example"}},
        "targetResources": [target],
    }


def esxi(kind: str) -> dict[str, Any]:
    return {
        "key": 1, "createdTime": WHEN, "userName": "root", "eventTypeId": kind,
        "host": {"name": "esx01"},
    }  # fmt: skip


# Squid ----------------------------------------------------------------------------------------
LINE = (
    "1766566800.000 150 10.0.0.5 TCP_MISS/200 1234 POST http://up.example/x ann "
    "HIER_DIRECT/203.0.113.9 application/zip"
)


def test_tel_10_squid_reads_the_request_size_when_it_is_logged() -> None:
    assert one("squid", f"{LINE} 52428800").attributes["bytes_sent"] == 52_428_800
    without = one("squid", LINE)
    assert "bytes_sent" not in without.attributes
    assert without.attributes["bytes"] == 1234


@pytest.mark.parametrize("sent", ["-", "abc", "-5", "1e9", "9" * 400])
def test_tel_10_a_request_size_that_is_no_size_is_never_a_number(sent: str) -> None:
    result = parse_logs("squid", f"{LINE} {sent}".encode())
    assert all("bytes_sent" not in clean.attributes or
               clean.attributes["bytes_sent"] is None for clean in result.records)  # fmt: skip


# Identity providers ---------------------------------------------------------------------------
def test_tel_10_okta_gives_the_app_its_scopes_the_role_and_the_device() -> None:
    consent = one(
        "okta",
        okta(
            "app.oauth2.as.consent.grant",
            target=[
                {"type": "scope", "id": "s1", "displayName": "mail.read"},
                {"type": "AppInstance", "id": "0oa1", "displayName": "Mail Helper"},
            ],
            debugContext={"debugData": {"grantedScopes": "mail.read, offline_access",
                                        "deviceFingerprint": "fp-1"}},
        ),
    )  # fmt: skip
    assert consent.action == "app_oauth2_as_consent_grant"
    assert consent.target is not None
    assert consent.target.id in ("Mail Helper", "0oa1")  # the app, not a scope
    assert consent.attributes["scopes"].split() == ["mail.read", "offline_access"]
    assert consent.device_id == "fp-1"

    role = okta(
        "user.account.privilege.grant",
        debugContext={"debugData": {"privilegeGranted": "Super administrator"}},
        device={"id": "guo1"},
    )
    assert one("okta", role).attributes["role"] == "Super administrator"
    # The id of a registered device stands apart: it is never equal to a browser's fingerprint, so
    # in one field the same laptop would look like two.
    assert one("okta", role).attributes["registered_device"] == "guo1"
    assert one("okta", role).device_id is None


def _session(**debug: str) -> dict[str, Any]:
    return okta(
        "user.session.start",
        authenticationContext={"externalSessionId": "102abc"},
        debugContext={"debugData": debug},
        device={"id": "guo1"} if debug.get("deviceFingerprint") is None else None,
    )


def test_tel_10_one_laptop_never_has_two_device_ids_in_okta() -> None:
    kinds = [{"deviceFingerprint": "fp-1", "dtHash": "dt-1"}, {"dtHash": "dt-2"}, {}]
    ids = {one("okta", _session(**debug)).device_id for debug in kinds}
    assert ids - {None} == {"fp-1"}


@pytest.mark.parametrize("word", ["unknown", "Unknown", " UNKNOWN "])
def test_tel_10_unknown_is_a_missing_value_and_not_a_session_or_a_person(word: str) -> None:
    item = okta(
        "user.session.start",
        actor={"id": word, "type": "User", "alternateId": "bob@corp.example"},
        authenticationContext={"externalSessionId": word},
        debugContext={"debugData": {"deviceFingerprint": word}},
        client={"geographicalContext": {"country": word, "city": word}},
    )
    found = one("okta", item)
    assert (found.session_id, found.device_id, found.geo) == (None, None, None)
    assert (found.actor.id, found.actor.name) == ("bob@corp.example", "bob@corp.example")


def test_tel_10_a_record_that_names_nobody_at_all_is_refused_with_a_reason() -> None:
    item = okta("user.session.start", actor={"id": "unknown", "alternateId": "unknown"})
    (record,) = parse_logs("okta", json.dumps(item).encode()).records
    found = normalize(record, parser="okta", source_id="s", organization_id="o", now=NOW)
    assert found == Rejected("missing_actor", "actor")


def entra_sign_in(code: int, details: str | None = None, **more: Any) -> dict[str, Any]:
    return {
        "id": "s-1", "createdDateTime": WHEN, "userId": "g-1",
        "userPrincipalName": "ann@corp.example", "correlationId": "c-1",
        "status": {"errorCode": code, "additionalDetails": details}, **more,
    }  # fmt: skip


@pytest.mark.parametrize(
    ("code", "details", "word"),
    [
        (0, None, "login"),
        (50126, None, "login"),  # a wrong password
        (500121, None, "user_mfa_okta_verify_deny_push"),
        (500121, "MFA denied; user declined the authentication", "user_mfa_okta_verify_deny_push"),
        (500121, "MFA denied; user did not respond to mobile app notification",
         "user_mfa_okta_verify_deny_push"),
        (500121, "MFA denied; invalid verification code", "login"),  # nobody was asked to approve
    ],
)  # fmt: skip
def test_tel_10_entra_says_when_a_prompt_was_denied(
    code: int, details: str | None, word: str
) -> None:
    found = one("entra_signin", entra_sign_in(code, details))
    assert found.action == word
    assert found.outcome.value == ("success" if code == 0 else "failure")
    assert found.attributes["source_action"] == "sign_in"


def test_tel_10_an_all_zero_id_in_entra_is_nobody() -> None:
    zeros = "00000000-0000-0000-0000-000000000000"
    found = one("entra_signin", entra_sign_in(50034, userId=zeros, correlationId=zeros))
    assert (found.actor.id, found.session_id) == ("ann@corp.example", None)


def test_tel_10_entra_gives_scopes_and_role_and_the_common_words() -> None:
    consent = one(
        "entra_audit",
        entra(
            "Consent to application",
            {
                "type": "ServicePrincipal", "displayName": "Mailer",
                "modifiedProperties": [{
                    "displayName": "ConsentAction.Permissions",
                    "newValue": '"[] => [[Id: x, ClientId: y, Scope: Mail.Read Files.Read.All]]"',
                }],
            },
        ),
    )  # fmt: skip
    assert consent.action == "app_oauth2_as_consent_grant"
    assert consent.attributes["source_action"] == "Consent to application"
    assert {"Mail.Read", "Files.Read.All"} <= set(consent.attributes["scopes"].split())

    role = one(
        "entra_audit",
        entra(
            "Add member to role",
            {
                "type": "User", "userPrincipalName": "eve@corp.example",
                "modifiedProperties": [
                    {"displayName": "Role.DisplayName", "newValue": '"Global Administrator"'}
                ],
            },
        ),
    )  # fmt: skip
    assert role.action == "user_account_privilege_grant"
    assert role.attributes["role"] == "Global Administrator"
    assert role.target is not None
    assert role.target.id == "eve@corp.example"


@pytest.mark.parametrize(
    ("name", "word"),
    [
        ("Add user", "user_lifecycle_create"),
        ("Reset user password", "user_account_reset_password"),
        ("Admin deleted security info", "user_mfa_factor_reset_all"),
        ("Update user", "update_user"),  # no rule has a word for it: the vendor's stays
    ],
)
def test_tel_10_entra_actions_become_the_words_the_rules_use(name: str, word: str) -> None:
    target = {"type": "User", "userPrincipalName": "eve@corp.example"}
    assert one("entra_audit", entra(name, target)).action == word


def test_tel_10_google_workspace_names_the_account_and_the_scopes() -> None:
    def activity(name: str, *parameters: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": {"time": WHEN, "uniqueQualifier": "1", "applicationName": "admin"},
            "actor": {"callerType": "USER", "email": "it@corp.example", "profileId": "1"},
            "events": [{"type": "t", "name": name, "parameters": list(parameters)}],
        }

    account = {"name": "USER_EMAIL", "value": "eve@corp.example"}
    made = one("google_workspace", activity("CREATE_USER", account))
    assert made.action == "user_lifecycle_create"
    assert made.target is not None
    assert made.target.id == "eve@corp.example"
    allowed = one(
        "google_workspace",
        activity(
            "authorize",
            {"name": "app_name", "value": "Mail Helper"},
            {"name": "scope", "multiValue": ["https://mail.google.com/", "openid"]},
        ),
    )
    assert allowed.action == "app_oauth2_as_consent_grant"
    assert allowed.attributes["scopes"] == "https://mail.google.com/ openid"


# Hypervisor and service accounts --------------------------------------------------------------
def test_tel_10_esxi_ways_in_are_host_changes_on_a_named_host() -> None:
    for kind in ("esx.audit.ssh.enabled", "esx.audit.lockdownmode.disabled"):
        found = one("vcenter", esxi(kind))
        assert (found.action, found.device_id) == ("host_config_changed", "esx01")
        assert found.attributes["source_action"] == kind


@pytest.mark.parametrize(
    ("kind", "name", "found"),
    [
        ("IAMUser", "svc-backup", ActorType.MACHINE),  # AWS calls a service account a user
        ("User", "CORP\\svc_sql", ActorType.MACHINE),
        ("User", "service-account-7", ActorType.MACHINE),
        ("User", "svcolar.jones@corp.example", ActorType.HUMAN),  # not only the letters
        ("User", "ann.svc-team@corp.example", ActorType.HUMAN),
        ("ai_agent", "svc-copilot", ActorType.AI_AGENT),  # said outright counts for more
    ],
)
def test_tel_10_a_service_account_is_known_by_its_name(
    kind: str, name: str, found: ActorType
) -> None:
    assert actor_type(kind, name) is found


# Ids ------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("parser", "sample", "digest"),
    [  # of the ids the samples got before the words above were introduced
        ("okta", "sample.json", "2832a7db84a75bf2"),
        ("entra_audit", "sample.json", "2d48bf6c96b8cabd"),
        ("google_workspace", "sample.json", "61687b23661e82eb"),
        ("squid", "sample.log", "613b1e8b569193a3"),
        ("vcenter", "sample.json", "f79e10a4b98bd67c"),
    ],
)
def test_tel_10_a_new_word_for_an_action_does_not_change_the_id_of_its_event(
    parser: str, sample: str, digest: str
) -> None:
    """Otherwise the same file sent in again after an update would be stored a second time."""
    data = (Path(__file__).parent.parent / "data" / "logs" / parser / sample).read_bytes()
    found = [
        normalize(r, parser=parser, source_id="s", organization_id="o", now=NOW)
        for r in parse_logs(parser, data).records
    ]
    ids = " ".join(e.id for e in found if isinstance(e, Event))
    assert hashlib.sha256(ids.encode()).hexdigest()[:16] == digest
