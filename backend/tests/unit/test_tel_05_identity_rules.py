"""TEL-05: the Sprint 4 rules on accounts, sessions, integrations and people. Each fires on what
it is written for and stays quiet on what only looks like it."""

from datetime import datetime

import pytest
from rule_helpers import T0, at, ev, fire, process, rules

from trustgrid.detect.engine import DetectEvent
from trustgrid.detect.lists import ListEntry


# DR-003: a session in two places ---------------------------------------------------------------
def used(minutes: float, ip: str, device: str | None = None, country: str | None = None):  # type: ignore[no-untyped-def]
    return ev(
        at(minutes=minutes), "user_authentication_sso", session_id="s1", src_ip=ip,
        device_id=device, country=country,
    )  # fmt: skip


@pytest.mark.parametrize(
    ("first", "second", "high", "low"),
    [
        (("1.1.1.1", "ws-1", "DE"), ("2.2.2.2", "ws-9", "NG"), 1, 1),
        (("1.1.1.1", "ws-1", "DE"), ("1.1.1.1", "ws-9", "DE"), 1, 0),
        (("1.1.1.1", None, "DE"), ("2.2.2.2", None, "NG"), 1, 1),
        (("1.1.1.1", "ws-1", "DE"), ("2.2.2.2", "ws-1", "DE"), 0, 1),  # a laptop taken home
        (("1.1.1.1", None, "DE"), ("2.2.2.2", None, "DE"), 0, 1),  # a cookie, or a laptop
        (("1.1.1.1", "ws-1", "DE"), ("2.2.2.2", None, None), 0, 1),  # unknown is not different
        (("1.1.1.1", "ws-1", None), ("1.1.1.1", None, "DE"), 0, 0),
        (("1.1.1.1", "ws-1", "DE"), ("1.1.1.1", "ws-1", "DE"), 0, 0),
    ],
)
def test_tel_05_dr_003_a_second_device_or_country_is_high_and_an_address_is_low(
    first: tuple[str, str | None, str | None],
    second: tuple[str, str | None, str | None],
    high: int,
    low: int,
) -> None:
    events = [used(0, *first), used(600, *second)]

    found, trace = fire("DR-003", events), fire("DR-003B", events)

    assert (len(found), len(trace)) == (high, low)
    assert all(a.severity == "high" for a in found)
    assert all(a.severity == "low" for a in trace)
    assert rules()["DR-003B"].detection_id == "DR-003"


def test_tel_05_dr_003_a_device_and_a_country_are_not_added_up() -> None:
    """One device and one country are two values, but not two of either."""
    events = [used(0, "1.1.1.1", "ws-1"), used(5, "1.1.1.1", None, "DE")]

    assert fire("DR-003", events) == []
    assert fire("DR-003", [used(0, "1.1.1.1", "ws-1"), used(25 * 60, "1.1.1.1", "ws-2")]) == []


# DR-004: consent -------------------------------------------------------------------------------
def consent(scopes: str, app: str = "Notes Helper", who: str = "ann@corp.example"):  # type: ignore[no-untyped-def]
    return ev(
        T0, "app_oauth2_as_consent_grant", who, target_type="app", target_id=app,
        attributes={"scopes": scopes},
    )  # fmt: skip


KNOWN = {"admin_accounts": ["boss@corp.example"], "known_integrations": ["Notes Helper"]}


def test_tel_05_dr_004_risky_access_given_by_somebody_who_is_no_administrator() -> None:
    (alert,) = fire("DR-004", [consent("openid Mail.Read offline_access")], **KNOWN)

    assert (alert.severity, alert.tactic) == ("high", "credential_access")
    assert fire("DR-004", [consent("openid profile email")], **KNOWN) == []
    assert fire("DR-004", [consent("mail.readme")], **KNOWN) == []  # whole words only
    assert fire("DR-004", [consent("Mail.Read", who="boss@corp.example")], **KNOWN) == []
    changes = {"approved_changes": ["ann@corp.example"]}
    assert fire("DR-004", [consent("Mail.Read")], **KNOWN, **changes) == []


def test_tel_05_dr_004_an_app_nobody_knows_counts_for_administrators_too() -> None:
    unknown = consent("repo, admin:org", app="Free PDF", who="boss@corp.example")

    assert fire("DR-004", [unknown], **KNOWN)


def test_tel_05_dr_004_is_silent_when_nothing_was_imported() -> None:
    assert fire("DR-004", [consent("Mail.Read")]) == []


# DR-005: integrations --------------------------------------------------------------------------
def token(when: datetime, records: object = 100, country: str | None = "US", who: str = "crm-sync"):  # type: ignore[no-untyped-def]
    return ev(
        when, "crm_records_read", who, source_type="saas_audit", surface="saas",
        actor_type="machine", country=country, attributes={"records": records},
    )  # fmt: skip


HOURLY = [token(at(hours=-h)) for h in range(1, 73)]


def test_tel_05_dr_005_an_integration_reads_far_more_than_usual() -> None:
    (alert,) = fire("DR-005", [*HOURLY, token(T0, 50_000)])

    assert (alert.entity, alert.severity) == ("crm-sync", "high")
    assert (alert.evidence["measured"], alert.evidence["unit"]) == (50_000, "records")
    assert fire("DR-005", [*HOURLY, token(T0, 4_000)]) == []  # not enough to matter
    assert fire("DR-005", [*HOURLY[:5], token(T0, 50_000)]) == []  # hardly any history
    busy = [token(at(hours=-h), 20_000) for h in range(1, 73)]
    assert fire("DR-005", [*busy, token(T0, 50_000)]) == []  # below three times its busiest hour


def test_tel_05_dr_005b_an_integration_token_used_from_a_new_country() -> None:
    assert len(fire("DR-005B", [*HOURLY, token(T0, country="NG")])) == 1
    assert fire("DR-005B", [*HOURLY, token(T0)]) == []
    assert fire("DR-005B", [*HOURLY, token(T0, country=None)]) == []  # not known, so not new
    assert fire("DR-005B", [*HOURLY[:20], token(T0, country="NG")]) == []  # less than three days
    assert fire("DR-005B", [*HOURLY, token(T0, country="NG", who="other")]) == []


# DR-006: help-desk reset -----------------------------------------------------------------------
def signed_in(when: datetime, device: str | None = "ws-1", country: str | None = "DE", **more):  # type: ignore[no-untyped-def]
    return ev(when, "login", device_id=device, country=country, **more)


def reset(when: datetime, target: str = "CORP\\ann") -> DetectEvent:
    return ev(
        when, "mfa_reset", "desk@corp.example", source_type="helpdesk", target_type="account",
        target_id=target,
    )  # fmt: skip


USUAL = [signed_in(at(days=-n)) for n in range(6, 0, -1)]


def test_tel_05_dr_006_a_reset_and_then_a_new_device() -> None:
    events = [*USUAL, reset(T0), signed_in(at(minutes=20), "ws-evil")]

    (alert,) = fire("DR-006", events)

    assert (alert.entity, alert.severity) == ("ann", "critical")
    assert alert.all_event_ids == (events[-2].id, events[-1].id)
    assert fire("DR-006", [*USUAL, reset(T0), signed_in(at(minutes=20), country="NG")])


@pytest.mark.parametrize(
    "events",
    [
        [*USUAL, reset(T0), signed_in(at(minutes=20))],  # their own laptop
        [*USUAL, reset(T0), signed_in(at(hours=3), "ws-new")],  # hours later
        [*USUAL, signed_in(at(minutes=-5), "ws-new"), reset(T0)],  # before the reset
        [*USUAL, reset(T0, "bob"), signed_in(at(minutes=20), "ws-new")],
        [*USUAL, reset(T0), signed_in(at(minutes=20), None, None)],  # not known
        [reset(T0), signed_in(at(minutes=20), "ws-new")],  # a new employee
        [*USUAL, reset(T0), signed_in(at(minutes=20), "ws-new", outcome="failure")],
    ],
)
def test_tel_05_dr_006_near_misses(events: list[DetectEvent]) -> None:
    assert fire("DR-006", events) == []


# DR-008: breached accounts ---------------------------------------------------------------------
def test_tel_05_dr_008_a_breached_account_signs_in() -> None:
    event = signed_in(T0)

    (alert,) = fire("DR-008", [event], breached_accounts=["ann@corp.example"])

    assert (alert.severity, alert.tactic) == ("high", "initial_access")
    assert fire("DR-008", [event]) == []
    assert fire("DR-008", [event], breached_accounts=["ann@partner.example", "joann"]) == []
    failed = signed_in(T0, outcome="failure")
    assert fire("DR-008", [failed], breached_accounts=["ann@corp.example"]) == []
    fixed = ListEntry("ann@corp.example", ends_at=at(days=-1))  # the password was changed
    assert fire("DR-008", [event], breached_accounts=[fixed]) == []


# DR-009: an approved change --------------------------------------------------------------------
def test_tel_05_dr_009_an_approved_change_is_quiet_for_its_account_and_time_only() -> None:
    attach = ev(T0, "attach_role_policy", "ann@corp.example", source_type="cloud_audit")
    planned = ListEntry("ann@corp.example", starts_at=at(hours=-1), ends_at=at(hours=1))

    assert fire("DR-009", [attach], approved_changes=[planned]) == []

    assert fire("DR-009", [attach])[0].severity == "critical"
    late = ev(at(hours=2), "attach_role_policy", "ann@corp.example", source_type="cloud_audit")
    assert fire("DR-009", [late], approved_changes=[planned])
    other = ev(T0, "attach_role_policy", "bob@corp.example", source_type="cloud_audit")
    assert fire("DR-009", [other], approved_changes=[planned])


# DR-010: new administrators --------------------------------------------------------------------
def created(target: str = "newbie@corp.example", **attributes: object) -> DetectEvent:
    return ev(T0, "user_lifecycle_create", "ann", target_id=target, attributes=attributes)


def granted(minutes: float = 30, target: str = "newbie@corp.example", **attributes: object):  # type: ignore[no-untyped-def]
    return ev(
        at(minutes=minutes), "user_account_privilege_grant", "ann", target_id=target,
        attributes=attributes,
    )  # fmt: skip


def test_tel_05_dr_010_a_new_account_becomes_an_administrator() -> None:
    (alert,) = fire("DR-010", [created(), granted(role="Super Admin")])

    assert (alert.entity, alert.severity, alert.tactic) == ("newbie", "high", "persistence")
    assert fire("DR-010", [created(), granted(role="Help Desk Reader")]) == []
    assert fire("DR-010", [granted(role="Super Admin")]) == []  # not a new account
    assert fire("DR-010", [created(), granted(role="Super Admin", target="old@corp.example")]) == []
    assert fire("DR-010", [created(), granted(25 * 60, role="Super Admin")]) == []


@pytest.mark.parametrize("who", ["ann", "newbie@corp.example"])
def test_tel_05_dr_010_an_approved_change_names_either_account(who: str) -> None:
    pair = [created(), granted(role="Super Admin")]
    born = [created(role="Org Admin")]

    assert fire("DR-010", pair, approved_changes=[who]) == []
    assert fire("DR-010B", born, approved_changes=[who]) == []
    assert fire("DR-010", pair, approved_changes=["bob"])
    assert fire("DR-010B", born, approved_changes=["bob"])


def test_tel_05_dr_010b_an_account_created_as_an_administrator() -> None:
    assert len(fire("DR-010B", [created(role="Org Admin")])) == 1
    assert fire("DR-010B", [created(role="Member")]) == []
    assert fire("DR-010B", [created()]) == []  # DR-010 watches what comes next


# DR-012: old keys ------------------------------------------------------------------------------
def test_tel_05_dr_012_an_old_privileged_key_is_used() -> None:
    call = ev(
        T0, "get_object", "deploy", source_type="cloud_audit",
        attributes={"access_key_id": "AKIAEXAMPLE1"},
    )  # fmt: skip

    (alert,) = fire("DR-012", [call], old_privileged_keys=["AKIAEXAMPLE1"])

    assert (alert.severity, alert.entity) == ("medium", "deploy")
    assert fire("DR-012", [call], old_key_accounts=["deploy"])
    assert fire("DR-012", [call], old_privileged_keys=["AKIAEXAMPLE2"], old_key_accounts=[]) == []
    assert fire("DR-012", [call]) == []  # no credentials imported
    not_yet = ListEntry("AKIAEXAMPLE1", starts_at=at(days=1))
    assert fire("DR-012", [call], old_privileged_keys=[not_yet]) == []
    temporary = ev(
        T0, "get_object", "deploy", source_type="cloud_audit",
        attributes={"access_key_id": "ASIAEXAMPLE1"},
    )  # fmt: skip
    assert fire("DR-012", [temporary], old_key_accounts=["deploy"]) == []  # not a kept key


# DR-013B: mass export --------------------------------------------------------------------------
def export(when: datetime, records: object, who: str = "ann@corp.example") -> DetectEvent:
    return ev(when, "bulk_export", who, source_type="saas_audit", attributes={"records": records})


def test_tel_05_dr_013b_a_day_of_exports_far_above_normal() -> None:
    days = [export(at(days=-n), 1000) for n in range(10, 0, -1)]

    (alert,) = fire("DR-013B", [*days, export(T0, 30_000), export(at(hours=1), 30_000)])

    assert (rules()["DR-013B"].detection_id, alert.severity) == ("DR-013", "high")
    assert fire("DR-013B", [*days, export(T0, 2_500)]) == []
    assert fire("DR-013B", [*days[-2:], export(T0, 60_000)]) == []  # two days are too few
    assert fire("DR-013B", [export(T0, 60_000)]) == []


# DR-016 and DR-017 on computers and hypervisors --------------------------------------------------
@pytest.mark.parametrize(
    ("rule", "command", "count"),
    [
        ("DR-016", "powershell Set-MpPreference -DisableRealtimeMonitoring $true", 1),
        ("DR-016", "powershell Set-MpPreference -DisableRealtimeMonitoring $false", 0),
        ("DR-016", "sc.exe stop WinDefend", 1),
        ("DR-016", "sc.exe query WinDefend", 0),
        ("DR-017", "wevtutil cl Security", 1),
        ("DR-017", "wevtutil qe Security", 0),
    ],
)
def test_tel_05_dr_016_and_017_on_a_computer(rule: str, command: str, count: int) -> None:
    assert len(fire(rule, [process(T0, "x.exe", command)])) == count


@pytest.mark.parametrize(
    ("setting", "count"), [("Syslog.global.logHost", 1), ("LockdownMode", 1), ("NTP", 0)]
)
def test_tel_05_dr_016_on_a_hypervisor(setting: str, count: int) -> None:
    event = ev(T0, "host_config_changed", "root", source_type="hypervisor", target_id=setting)

    assert len(fire("DR-016", [event])) == count


# DR-018: remote-access tools -------------------------------------------------------------------
def test_tel_05_dr_018_a_remote_tool_that_is_not_approved() -> None:
    portable = process(T0, "C:\\Users\\ann\\Downloads\\AnyDesk.exe")

    (alert,) = fire("DR-018", [portable])

    assert (alert.entity, alert.severity) == ("ws-ann", "high")
    assert fire("DR-018", [portable], approved_remote_tools=["teamviewer"])
    assert fire("DR-018", [portable], approved_remote_tools=["anydesk"]) == []
    here = ListEntry("anydesk", scope="ws-ann")
    assert fire("DR-018", [portable], approved_remote_tools=[here]) == []
    elsewhere = ListEntry("anydesk", scope="ws-bob")
    assert fire("DR-018", [portable], approved_remote_tools=[elsewhere])
    assert fire("DR-018", [process(T0, "C:\\Windows\\System32\\notepad.exe")]) == []
    assert fire("DR-018", [process(T0, "C:\\Temp\\renamed.exe")]) == []  # known to be missed


# DR-023 and DR-024: builds ---------------------------------------------------------------------
def build(action: str, package: str = "left-pad", **attributes: object) -> DetectEvent:
    return ev(
        T0, action, "ci-runner", source_type="build", target_id=package, attributes=attributes
    )


@pytest.mark.parametrize(
    ("attributes", "count"),
    [
        ({"spawned_process": "/bin/sh"}, 1),
        ({"spawned_process": "bash -c 'curl x'"}, 1),
        ({"destination": "drop.example.net"}, 1),
        ({"destination": "registry.npmjs.org"}, 0),
        ({"spawned_process": "node"}, 0),
        ({"spawned_process": "node-gyp"}, 0),
        ({}, 0),
    ],
)
def test_tel_05_dr_023_an_install_script(attributes: dict[str, str], count: int) -> None:
    found = fire("DR-023", [build("package_install_script", **attributes)])

    assert [(a.entity, a.severity) for a in found] == [("left-pad", "high")] * count


def test_tel_05_dr_024_an_unknown_registry_or_a_lookalike_name() -> None:
    strange = build("dependency_added", registry="npm.example.net")

    (alert,) = fire("DR-024", [strange])

    assert alert.severity == "medium"
    assert fire("DR-024", [strange], approved_registries=["npm.example.net"]) == []
    assert fire("DR-024", [build("dependency_added", registry="https://pypi.org/simple")]) == []
    assert fire("DR-024", [build("dependency_added", registry="pypi.org.example.net")])
    lookalike = build("dependency_added", "reqeusts", registry="pypi.org", lookalike_of="requests")
    assert fire("DR-024", [lookalike])


# DR-027: people --------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("rule", "field"),
    [
        ("DR-027", "device_fingerprint"), ("DR-027B", "phone_fingerprint"),
        ("DR-027C", "payment_fingerprint"), ("DR-027D", "resume_fingerprint"),
    ],
)  # fmt: skip
def test_tel_05_dr_027_two_people_share_something(rule: str, field: str) -> None:
    def person(day: float, reference: str, **shared: object) -> DetectEvent:
        return ev(
            at(days=day), "person_registered", "hr", source_type="hr", target_id=reference,
            attributes=shared,
        )  # fmt: skip

    (alert,) = fire(rule, [person(0, "C-1", **{field: "f1"}), person(9, "C-2", **{field: "f1"})])

    assert (rules()[rule].detection_id, alert.severity) == ("DR-027", "medium")
    same = [person(0, "C-1", **{field: "f1"}), person(9, "C-1", **{field: "f1"})]
    assert fire(rule, same) == []  # one person, registered again
    assert fire(rule, [person(0, "C-1", **{field: "f1"}), person(9, "C-2", **{field: "f2"})]) == []
    assert fire(rule, [person(0, "C-1", **{field: "f1"}), person(20, "C-2", **{field: "f1"})]) == []
    assert fire(rule, [person(0, "C-1"), person(9, "C-2")]) == []  # nothing given


# DR-030: dormant integrations ------------------------------------------------------------------
def test_tel_05_dr_030_a_dormant_integration_wakes_up() -> None:
    others = [token(at(days=-n), who="crm-sync") for n in range(6, 0, -1)]
    awake = token(T0, who="old-mailer")
    dormant = {"dormant_integrations": ["old-mailer"]}

    (alert,) = fire("DR-030", [*others, awake], **dormant)

    assert (alert.entity, alert.severity) == ("old-mailer", "high")
    assert fire("DR-030", [*others, awake], dormant_integrations=["something-else"]) == []
    assert fire("DR-030", [*others, awake]) == []  # no integrations imported
    assert fire("DR-030", [awake], **dormant) == []  # the first event of a new log source
    active = [token(at(days=-n), who="old-mailer") for n in range(6, 0, -1)]
    assert fire("DR-030", [*active, awake], **dormant) == []  # the inventory is out of date
