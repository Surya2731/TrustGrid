"""TEL-01: log parsers. Real vendor formats go in; who, what, to what, when, outcome and where
from come out. Bad lines are counted, never fatal, and nothing hostile can make a parser raise."""

import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from trustgrid.ingest.logs import PARSERS, ParseResult, get_parser, parse_logs
from trustgrid.ingest.logs.registry import UnknownParserError
from trustgrid.schemas.event import SourceType

DATA = Path(__file__).parent.parent / "data" / "logs"
SAMPLES = {
    "okta": "sample.json",
    "entra_signin": "sample.json",
    "entra_audit": "sample.json",
    "google_workspace": "sample.json",
    "cloudtrail": "sample.json",
    "github_audit": "sample.ndjson",
    "sysmon": "sample.ndjson",
    "squid": "sample.log",
    "vcenter": "sample.json",
    "trustgrid_json": "sample.ndjson",
}


def sample(name: str) -> bytes:
    return (DATA / name / SAMPLES[name]).read_bytes()


def parsed(name: str) -> ParseResult:
    return parse_logs(name, sample(name))


def jsonable(result: ParseResult) -> dict[str, Any]:
    return json.loads(json.dumps(asdict(result), sort_keys=True, default=str))


def test_tel_01_every_parser_has_a_sample_and_the_other_way_round() -> None:
    assert set(PARSERS) == set(SAMPLES)
    assert all((DATA / name / SAMPLES[name]).is_file() for name in SAMPLES)
    assert all(p.description for p in PARSERS.values())


# T01: identity provider logs ------------------------------------------------------------------
def test_tel_01_t01_okta_fields_are_extracted() -> None:
    result = parsed("okta")

    assert (len(result.records), result.errors) == (4, [])
    login, failed, password, policy = result.records
    assert login.timestamp == "2026-12-01T08:15:30.123Z"
    assert login.action == "user.session.start"
    assert (login.actor_id, login.actor_name, login.actor_kind) == (
        "00u1abcd2efGhIjK3l4m",
        "ana.diaz@example.test",
        "User",
    )
    assert (login.target_type, login.target_id) == ("AppInstance", "Okta Dashboard")
    assert login.outcome == "success"
    assert (login.src_ip, login.country, login.city) == ("203.0.113.10", "United States", "Austin")
    assert login.session_id == "idxAbC123"
    assert login.attributes["user_agent"].startswith("Mozilla")
    assert failed.outcome == "failure"
    assert failed.attributes["reason"] == "INVALID_CREDENTIALS"
    assert (password.actor_name, password.target_type, password.target_id) == (
        "it.admin@example.test",
        "User",
        "ana.diaz@example.test",
    )
    assert policy.outcome is None  # SKIPPED: the source does not say success or failure
    assert policy.src_ip is None  # "not-an-ip" is not kept as an address
    assert policy.target_id is None


def test_tel_01_t01_entra_sign_ins_read_the_status_code_and_the_place() -> None:
    result = parsed("entra_signin")

    assert (len(result.records), result.errors) == (2, [])
    ok, bad = result.records
    assert (ok.action, ok.actor_name, ok.target_id) == (
        "sign_in",
        "ben.okafor@example.test",
        "Microsoft Office 365 Portal",
    )
    assert (ok.outcome, ok.src_ip, ok.country, ok.city) == ("success", "192.0.2.44", "NG", "Lagos")
    assert ok.device_id == "d1e2v3"
    assert ok.session_id.startswith("cc1b1f3c")
    assert (bad.outcome, bad.src_ip, bad.attributes["error_code"]) == (
        "failure",
        "2001:db8::1",
        50126,
    )
    assert bad.device_id is None
    assert bad.attributes["risk_level"] == "high"


def test_tel_01_t01_entra_audit_names_a_user_or_an_app_as_the_actor() -> None:
    by_user, by_app = parsed("entra_audit").records

    assert (by_user.action, by_user.actor_name, by_user.actor_kind) == (
        "Add member to role",
        "it.admin@example.test",
        "User",
    )
    assert (by_user.target_type, by_user.target_id, by_user.outcome) == (
        "User",
        "ben.okafor@example.test",
        "success",
    )
    assert by_user.src_ip == "203.0.113.22"
    assert (by_app.actor_name, by_app.actor_kind, by_app.outcome) == (
        "Provisioning Bot",
        "Application",
        "failure",
    )
    assert by_app.actor_id == "22222222-0000-4000-8000-000000000002"


def test_tel_01_t01_google_workspace_gives_one_record_per_event() -> None:
    result = parsed("google_workspace")

    assert (len(result.records), result.errors) == (4, [])  # the last activity holds two events
    ok, bad, change, reset = result.records
    assert (ok.action, ok.outcome, ok.actor_name, ok.src_ip) == (
        "login_success",
        "success",
        "cy.novak@example.test",
        "203.0.113.55",
    )
    assert (bad.action, bad.outcome) == ("login_failure", "failure")
    assert bad.attributes["login_failure_type"] == "login_failure_wrong_password"
    assert (change.outcome, reset.outcome) == (None, None)
    assert (change.line, reset.line) == (3, 3)
    assert {change.action, reset.action} == {"CHANGE_PASSWORD", "RESET_SIGN_IN_COOKIES"}


# T02: cloud audit -----------------------------------------------------------------------------
def test_tel_01_t02_cloudtrail_extracts_actor_action_and_resource() -> None:
    result = parsed("cloudtrail")

    assert (len(result.records), result.errors) == (5, [])
    read, attach, denied, service, root = result.records
    assert (read.actor_id, read.actor_name, read.actor_kind) == (
        "arn:aws:iam::123456789012:user/dev.rao",
        "dev.rao",
        "IAMUser",
    )
    assert (read.action, read.target_type, read.target_id) == (
        "GetObject",
        "AWS::S3::Object",
        "arn:aws:s3:::finance-exports/q4.csv",
    )
    assert (read.outcome, read.src_ip) == ("success", "203.0.113.77")
    assert read.attributes["region"] == "us-east-1"
    assert read.attributes["read_only"] is True
    assert (attach.actor_name, attach.actor_kind) == (
        "Deploy",
        "AssumedRole",
    )  # the role, not the session
    assert (attach.target_type, attach.target_id) == ("iam_role", "Deploy")
    assert attach.attributes["mfa_authenticated"] == "false"
    assert (denied.outcome, denied.attributes["error_code"]) == ("failure", "AccessDenied")
    assert (denied.target_type, denied.target_id) == ("iam_user", "it.admin")
    assert (service.actor_name, service.actor_kind) == (
        "cloudformation.amazonaws.com",
        "AWSService",
    )
    assert service.src_ip is None
    assert service.attributes["source_address"] == "cloudformation.amazonaws.com"
    assert (service.target_type, service.target_id) == ("service", "ec2.amazonaws.com")
    assert (root.actor_kind, root.outcome) == ("Root", "failure")  # ConsoleLogin: Failure


def test_tel_01_cloudtrail_reads_one_record_per_line_as_well() -> None:
    records = json.loads(sample("cloudtrail"))["Records"]
    lines = "\n".join(json.dumps(r) for r in records).encode()

    assert [r.action for r in parse_logs("cloudtrail", lines).records] == [
        r["eventName"] for r in records
    ]


def test_tel_01_other_sources_are_read_too() -> None:
    gh = parsed("github_audit").records
    assert [r.action for r in gh] == [
        "repo.create",
        "oauth_authorization.create",
        "org.add_member",
        "protected_branch.destroy",
    ]
    assert (gh[0].target_type, gh[0].target_id, gh[0].country) == (
        "repository",
        "example-org/payments",
        "US",
    )
    assert gh[0].timestamp == 1764589200000
    assert gh[3].timestamp == 1764589560000
    assert (gh[2].target_type, gh[2].target_id) == ("user", "new-hire")
    assert gh[3].src_ip is None

    sysmon = parsed("sysmon").records
    assert [r.action for r in sysmon] == [
        "process_create",
        "network_connection",
        "file_create",
        "dns_query",
        "sysmon_event_255",
    ]
    assert sysmon[0].attributes["command_line"].startswith("powershell.exe -nop")
    assert (sysmon[1].target_type, sysmon[1].target_id, sysmon[1].src_ip) == (
        "network_endpoint",
        "203.0.113.250:443",
        "10.1.2.3",
    )
    assert (sysmon[2].target_id, sysmon[2].device_id) == (
        "C:\\Users\\ana.diaz\\Downloads\\invoice.zip",
        "WS-FIN-07",
    )
    assert sysmon[3].target_id == "evil.example.test"
    assert sysmon[4].actor_id is None

    proxy = parsed("squid").records
    assert [r.outcome for r in proxy] == ["success", "failure", "success", "failure", None]
    assert (proxy[0].actor_id, proxy[0].src_ip, proxy[0].action) == ("10.0.0.5", "10.0.0.5", "get")
    assert proxy[1].actor_id == "ana.diaz"
    assert (proxy[2].action, proxy[2].target_type, proxy[2].target_id) == (
        "connect",
        "host",
        "files.example.test:443",
    )
    assert proxy[0].attributes["domain"] == "example.com"
    assert proxy[0].timestamp == 1764590400.123

    vc = parsed("vcenter").records
    assert [r.outcome for r in vc] == ["success", "failure", None, None]
    assert (vc[2].target_type, vc[2].target_id) == ("vm", "vm-fileserver")
    assert (vc[3].target_type, vc[3].target_id) == ("datastore", "datastore1")
    assert vc[0].src_ip == "10.9.9.9"


# T03: bad lines -------------------------------------------------------------------------------
def with_corrupt_line(name: str) -> tuple[bytes, int]:
    """The sample as one record per line, with a broken line in the middle. Returns the data and
    the number of good records it holds."""
    good = parsed(name).records
    unique = list(dict.fromkeys(json.dumps(r.raw) if name != "squid" else str(r.raw) for r in good))
    clean = ("\n".join(unique) + "\n").encode()
    unique.insert(1, "garbage line" if name == "squid" else "{this is not valid ]")
    return ("\n".join(unique) + "\n").encode(), parse_logs(name, clean).total


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_tel_01_t03_a_corrupt_line_is_counted_and_the_others_are_processed(name: str) -> None:
    data, expected = with_corrupt_line(name)

    result = parse_logs(name, data)

    assert len(result.records) == expected
    assert expected >= 2
    assert [(e.line, e.reason) for e in result.errors] == [
        (2, "bad_line" if name == "squid" else "not_json")
    ]
    assert result.total == expected + 1
    assert result.truncated is False


def test_tel_01_t03_the_error_never_repeats_what_was_in_the_line() -> None:
    secret = "SuperSecretValue-ABC123"
    result = parse_logs("okta", f'{{"published": "{secret}" ,,, }}\n'.encode())
    squid = parse_logs("squid", f"x y z {secret}\n".encode())

    assert secret not in repr(result.errors)
    assert secret not in repr(squid.errors)


def test_tel_01_a_record_without_what_the_parser_cannot_do_without_is_an_error() -> None:
    no_time = parse_logs("okta", b'{"eventType": "user.session.start"}')
    no_action = parse_logs("cloudtrail", b'{"eventTime": "2026-12-01T00:00:00Z"}')
    no_events = parse_logs("google_workspace", b'{"id": {"time": "2026-12-01T00:00:00Z"}}')
    bad_squid = parse_logs(
        "squid", b"1764590400.1 5 10.0.0.1 TCP_MISS/abc 100 GET http://x/ - H/1 -"
    )

    assert [(e.reason, e.field) for e in no_time.errors] == [("missing_field", "published")]
    assert [(e.reason, e.field) for e in no_action.errors] == [("missing_field", "eventName")]
    assert [(e.reason, e.field) for e in no_events.errors] == [("missing_field", "events")]
    assert [e.reason for e in bad_squid.errors] == ["bad_line"]
    assert all(r.records == [] for r in (no_time, no_action, no_events, bad_squid))


def test_tel_01_an_item_that_is_not_an_object_is_an_error_and_the_rest_is_read() -> None:
    data = b'[{"published":"2026-12-01T00:00:00Z","eventType":"a.b"}, 7, "x", null]'

    result = parse_logs("okta", data)

    assert len(result.records) == 1
    assert [(e.line, e.reason) for e in result.errors] == [
        (2, "not_an_object"),
        (3, "not_an_object"),
        (4, "not_an_object"),
    ]


def test_tel_01_empty_files_comments_and_a_byte_order_mark_are_handled() -> None:
    assert parse_logs("okta", b"").total == 0
    assert parse_logs("okta", b"  \n\n ").total == 0
    assert parse_logs("squid", b"# only a comment\n\n").total == 0
    with_bom = b"\xef\xbb\xbf" + sample("okta")
    assert len(parse_logs("okta", with_bom).records) == 4


def test_tel_01_the_record_limit_stops_the_read_and_says_so() -> None:
    lines = "\n".join(
        json.dumps({"published": "2026-12-01T00:00:00Z", "eventType": f"e.{n}"}) for n in range(50)
    )

    result = parse_logs("okta", lines.encode(), max_records=10)

    assert (len(result.records), result.truncated) == (10, True)


# hostile input --------------------------------------------------------------------------------
@pytest.mark.parametrize("name", sorted(SAMPLES))
@settings(
    max_examples=60, suppress_health_check=[HealthCheck.function_scoped_fixture], deadline=None
)
@given(data=st.binary(max_size=2000))
def test_tel_01_no_parser_raises_on_any_bytes(name: str, data: bytes) -> None:
    result = parse_logs(name, data)

    assert result.parser == name
    assert result.total >= 0


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_tel_01_deeply_nested_and_oddly_typed_json_is_an_error_not_a_crash(name: str) -> None:
    deep = b"[" * 5000 + b"]" * 5000
    odd = json.dumps(
        [
            {
                "published": [1],
                "eventType": {"a": 1},
                "eventTime": 5,
                "createdDateTime": True,
                "events": "x",
                "actor": 7,
                "userIdentity": "str",
                "status": [1],
                "id": 3,
            }
        ]
    ).encode()

    assert parse_logs(name, deep).records == []
    assert parse_logs(name, odd).records == []


def test_tel_01_values_that_look_like_commands_are_kept_as_plain_text() -> None:
    payload = "=cmd|' /C calc'!A1; <script>alert(1)</script>; $(rm -rf /)"
    line = json.dumps({"published": "2026-12-01T00:00:00Z", "eventType": payload})

    (record,) = parse_logs("okta", line.encode()).records

    assert record.action == payload


def test_tel_01_a_very_long_value_is_cut_short() -> None:
    line = json.dumps({"published": "2026-12-01T00:00:00Z", "eventType": "x" * 100_000})

    (record,) = parse_logs("okta", line.encode()).records

    assert len(record.action) == 2048


def test_tel_01_an_unknown_parser_name_is_refused() -> None:
    with pytest.raises(UnknownParserError):
        get_parser("nope")


def test_tel_01_the_source_type_of_each_record_matches_its_parser() -> None:
    for name, parser in PARSERS.items():
        assert isinstance(parser.source_type, SourceType)
        assert {r.source_type for r in parsed(name).records} == {parser.source_type.value}


# T04: golden files ----------------------------------------------------------------------------
@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_tel_01_t04_each_sample_parses_to_its_stored_expected_output(name: str) -> None:
    expected_file = DATA / name / "expected.json"
    actual = jsonable(parsed(name))
    if os.environ.get("UPDATE_GOLDEN"):
        expected_file.write_text(json.dumps(actual, indent=2, sort_keys=True) + "\n")

    assert actual == json.loads(expected_file.read_text())


# T05: real-format samples ---------------------------------------------------------------------
@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_tel_01_t05_samples_modeled_on_vendor_documentation_parse_without_errors(name: str) -> None:
    result = parsed(name)

    assert result.errors == []
    assert len(result.records) >= 2
    for record in result.records:
        assert record.action
        assert record.timestamp not in (None, "")
        assert record.raw
