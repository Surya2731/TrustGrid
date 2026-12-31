"""IDN-02: classify an identity as human, machine, AI agent or shadow, and say why."""

from typing import Any

import pytest

from trustgrid.identity.classifier import (
    Context,
    Subject,
    classify,
    confidence_of,
)
from trustgrid.schemas.identity import IdentityClass

H, M, A, S = (
    IdentityClass.HUMAN,
    IdentityClass.MACHINE,
    IdentityClass.AI_AGENT,
    IdentityClass.SHADOW,
)
UNSANCTIONED = Context(sanctioned_sources=frozenset({"ad", "hr"}))


def subject(
    name: str = "x",
    *,
    external_id: str | None = None,
    source: str = "ad",
    owner: str | None = None,
    **attributes: Any,
) -> Subject:
    return Subject(
        source=source,
        external_id=external_id or name,
        name=name,
        owner=owner,
        raw_attributes=attributes,
    )


# IDN-02-T01 ----------------------------------------------------------------------------------
def test_idn_02_t01_a_service_account_with_no_interactive_logon_is_a_machine() -> None:
    result = classify(subject("svc-backup", interactive_logon="false"))
    assert result.identity_class is M
    assert result.rule == "machine.no_interactive_logon"
    assert result.confidence == "high"


@pytest.mark.parametrize("value", [False, "false", "False", "no", "NO", 0, "0"])
def test_idn_02_no_interactive_logon_is_read_in_every_spelling(value: object) -> None:
    result = classify(subject("Pat Quinn", interactive_logon=value))
    assert (result.identity_class, result.rule) == (M, "machine.no_interactive_logon")


@pytest.mark.parametrize("value", [True, "true", "yes", 1, "", None])
def test_idn_02_interactive_logon_allowed_proves_nothing(value: object) -> None:
    result = classify(subject("Pat Quinn", interactive_logon=value))
    assert result.rule != "machine.no_interactive_logon"


def test_idn_02_the_attribute_name_may_be_written_several_ways() -> None:
    for key in ("InteractiveLogon", "interactiveLogon", "allow_interactive_logon"):
        result = classify(subject("Pat Quinn", **{key: "false"}))
        assert result.identity_class is M, key


@pytest.mark.parametrize(
    "name",
    [
        "svc-backup",
        "SVC_SQL",
        "svc.reports",
        "svcBackup",
        "service-account-billing",
        "srv-print",
        "backup-job-005",
        "etl-pipeline",
        "ci-runner",
        "nightly_batch",
        "build-daemon",
        "sync-robot",
        "automation-user",
        "sa-deploy",
        "app-reporting",
        "ci-deploy",
        "api-gateway",
        "integration-hubspot",
        "ci-bot",
        "monitoring-agent",
        "backup_agent",
    ],
)
def test_idn_02_service_account_names_are_machines(name: str) -> None:
    result = classify(subject(name))
    assert (result.identity_class, result.rule) == (M, "machine.name_marker")
    assert result.confidence == "medium"


def test_idn_02_the_login_name_counts_as_well_as_the_display_name() -> None:
    result = classify(subject("Backup Writer", external_id="svc-backup"))
    assert result.identity_class is M


def test_idn_02_the_reason_names_the_marker_not_the_account() -> None:
    result = classify(subject("svc-backup"))
    assert "svc" in result.reason
    assert "svc-backup" not in result.reason


@pytest.mark.parametrize(
    "name",
    [
        "Sa Lee",
        "App Developer",
        "Robert Botha",
        "Sasha Applegate",
        "Cinderella Apiary",
        "Jobs Steve",
    ],
)
def test_idn_02_ordinary_names_that_contain_marker_letters_are_not_machines(name: str) -> None:
    result = classify(subject(name))
    assert result.identity_class is H, name


# IDN-02-T02 ----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "marker",
    ["assistant", "Assistant", "bot", "BOT", "ai_agent", "ai", "copilot", "llm", "chatbot"],
)
def test_idn_02_t02_a_token_marked_assistant_or_bot_is_an_ai_agent(marker: str) -> None:
    result = classify(subject("support-token", type=marker))
    assert result.identity_class is A
    assert result.rule == "ai.type_marker"
    assert result.confidence == "high"


@pytest.mark.parametrize(
    "key",
    [
        "type",
        "kind",
        "category",
        "account_type",
        "accountType",
        "identity_type",
        "owner_type",
        "OwnerType",
    ],
)
def test_idn_02_t02_the_marking_may_sit_under_several_attribute_names(key: str) -> None:
    assert classify(subject("tok", **{key: "assistant"})).identity_class is A


@pytest.mark.parametrize(
    "owner", ["assistant", "bot", "ai_agent", "copilot", "Support Assistant", "bot:helpdesk"]
)
def test_idn_02_t02_an_owner_marked_as_an_assistant_makes_an_ai_agent(owner: str) -> None:
    result = classify(subject("helpdesk-token", owner=owner))
    assert (result.identity_class, result.rule) == (A, "ai.owner_marker")


@pytest.mark.parametrize(
    "name",
    [
        "support-assistant",
        "ops-copilot",
        "gpt-summarizer",
        "chatbot-faq",
        "ai-agent-7",
        "LLM_gateway",
    ],
)
def test_idn_02_ai_names_are_ai_agents_with_medium_confidence(name: str) -> None:
    result = classify(subject(name))
    assert (result.identity_class, result.rule, result.confidence) == (
        A,
        "ai.name_marker",
        "medium",
    )


def test_idn_02_a_ci_bot_is_a_machine_but_a_bot_typed_token_is_an_ai_agent() -> None:
    assert classify(subject("ci-bot")).identity_class is M
    assert classify(subject("ci-bot", type="bot")).identity_class is A


def test_idn_02_a_person_called_ai_is_not_an_agent() -> None:
    assert classify(subject("Ai Nguyen")).identity_class is H


def test_idn_02_a_software_agent_is_a_machine_but_an_ai_agent_is_an_ai_agent() -> None:
    assert classify(subject("monitoring-agent")).identity_class is M
    assert classify(subject("ai-agent-7")).identity_class is A
    assert classify(subject("Agent Smith")).identity_class is H  # a person, not an identifier


def test_idn_02_ai_beats_machine() -> None:
    assert classify(subject("svc-assistant")).identity_class is A


# IDN-02-T03 ----------------------------------------------------------------------------------
def test_idn_02_t03_an_account_in_no_sanctioned_source_is_shadow() -> None:
    result = classify(subject("Dana Lee", source="cloud"), UNSANCTIONED)
    assert (result.identity_class, result.rule) == (S, "shadow.unsanctioned")
    assert "cloud" in result.reason
    assert result.confidence == "medium"


def test_idn_02_t03_the_same_account_in_a_sanctioned_directory_is_not_shadow() -> None:
    ctx = Context(
        sanctioned_sources=frozenset({"ad"}), known_accounts=frozenset({"dana.lee@corp.example"})
    )
    cloud = subject("Dana Lee", external_id="dana.lee@corp.example", source="cloud")
    assert classify(cloud, ctx).identity_class is H


@pytest.mark.parametrize(
    "known",
    ["dana lee", "dana.lee", "DANA.LEE"],
)
def test_idn_02_matching_is_on_the_whole_name_or_login_ignoring_case(known: str) -> None:
    ctx = Context(sanctioned_sources=frozenset({"ad"}), known_accounts=frozenset({known.lower()}))
    by_name = subject("Dana Lee", external_id="x123", source="cloud")
    by_login = subject("D Lee", external_id=known, source="cloud")
    assert classify(by_login, ctx).identity_class is not S
    if known.lower() == "dana lee":
        assert classify(by_name, ctx).identity_class is not S


def test_idn_02_only_whole_matches_count_not_pieces_of_a_name() -> None:
    ctx = Context(
        sanctioned_sources=frozenset({"ad"}), known_accounts=frozenset({"dana.lee@corp.example"})
    )
    other = subject("Dana Lee", external_id="dana.lee", source="cloud")  # local part only
    assert classify(other, ctx).identity_class is S


def test_idn_02_an_email_in_the_attributes_can_match() -> None:
    ctx = Context(
        sanctioned_sources=frozenset({"ad"}), known_accounts=frozenset({"dana.lee@corp.example"})
    )
    cloud = subject("Dana Lee", external_id="u-77", source="cloud", mail="Dana.Lee@Corp.Example")
    assert classify(cloud, ctx).identity_class is H


def test_idn_02_an_account_in_a_sanctioned_source_is_never_shadow() -> None:
    assert classify(subject("Dana Lee", source="hr"), UNSANCTIONED).identity_class is H


def test_idn_02_without_a_sanctioned_list_nothing_is_called_shadow() -> None:
    result = classify(subject("Dana Lee", source="cloud"), Context())
    assert result.identity_class is H  # judged on its own evidence


def test_idn_02_shadow_beats_human_but_not_machine_or_ai() -> None:
    assert classify(subject("Dana Lee", source="cloud"), UNSANCTIONED).identity_class is S
    machine = classify(subject("svc-backup", source="cloud"), UNSANCTIONED)
    assert machine.identity_class is M
    assert "not in a sanctioned source" in machine.reason  # the extra finding is kept visible
    ai = classify(subject("ops-copilot", source="cloud"), UNSANCTIONED)
    assert ai.identity_class is A
    assert "not in a sanctioned source" in ai.reason


def test_idn_02_a_sanctioned_machine_has_no_extra_note() -> None:
    assert "sanctioned" not in classify(subject("svc-backup", source="ad"), UNSANCTIONED).reason


# IDN-02-T04 ----------------------------------------------------------------------------------
def test_idn_02_t04_a_normal_employee_record_is_human() -> None:
    result = classify(
        subject("John Doe", external_id="jdoe", Department="Sales", Title="Account Executive")
    )
    assert result.identity_class is H
    assert result.rule == "human.employee_record"
    assert result.confidence == "high"


def test_idn_02_a_person_like_name_alone_is_human_with_medium_confidence() -> None:
    result = classify(subject("John Q. Doe", external_id="jdoe"))
    assert (result.identity_class, result.rule, result.confidence) == (
        H,
        "human.person_name",
        "medium",
    )


@pytest.mark.parametrize(
    "name", ["Jean-Luc Picard", "Ana María Núñez", "Siobhán O'Neill", "李 明", "Zoë Müller"]
)
def test_idn_02_names_from_many_languages_look_like_people(name: str) -> None:
    assert classify(subject(name, external_id="u1")).identity_class is H


def test_idn_02_an_email_style_sign_in_name_is_a_person() -> None:
    result = classify(subject("jdoe", external_id="jdoe@corp.example"))
    assert (result.identity_class, result.rule) == (H, "human.sign_in_email")


def test_idn_02_a_console_password_is_evidence_of_a_person() -> None:
    result = classify(
        subject("alice", external_id="arn:aws:iam::1:user/alice", password_enabled="true")
    )
    assert (result.identity_class, result.rule) == (H, "human.console_login")
    assert result.confidence == "medium"


def test_idn_02_an_access_key_with_no_console_password_is_a_machine() -> None:
    record = subject(
        "deploy",
        external_id="arn:aws:iam::1:user/deploy",
        password_enabled="false",
        access_key_1_active="true",
    )
    result = classify(record)
    assert (result.identity_class, result.rule, result.confidence) == (
        M,
        "machine.aws_programmatic_only",
        "medium",
    )
    second_key = subject(
        "deploy", password_enabled="false", access_key_1_active="false", access_key_2_active="true"
    )
    assert classify(second_key).identity_class is M


def test_idn_02_no_password_and_no_key_proves_nothing() -> None:
    record = subject(
        "x", password_enabled="false", access_key_1_active="false", access_key_2_active="false"
    )
    assert classify(record).identity_class is None


# Not enough evidence --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "name", ["jdoe", "x", "admin", "backup", "Administrator", "12345", "guest"]
)
def test_idn_02_without_evidence_the_answer_is_unclassified_not_a_guess(name: str) -> None:
    result = classify(subject(name))
    assert result.identity_class is None
    assert result.rule == "none.insufficient_evidence"
    assert result.confidence == "low"
    assert result.reason


def test_idn_02_every_result_has_a_reason_a_rule_and_a_confidence() -> None:
    samples = [
        subject("svc-a"),
        subject("ops-copilot"),
        subject("John Doe"),
        subject("zzz"),
        subject("Dana Lee", source="cloud"),
    ]
    for sample in samples:
        result = classify(sample, UNSANCTIONED)
        assert result.rule
        assert result.reason
        assert result.confidence in {"high", "medium", "low"}
        assert len(result.reason) <= 255
        assert confidence_of(result.rule) == result.confidence


def test_idn_02_confidence_of_an_unknown_or_source_rule() -> None:
    assert confidence_of("source.stated") == "high"
    assert confidence_of("retired.old_rule") is None
    assert confidence_of(None) is None


# Robustness -----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "attributes",
    [
        {},
        {"type": None},
        {"type": ["bot"]},
        {"type": {"nested": "bot"}},
        {"interactive_logon": [False]},
        {"password_enabled": None, "access_key_1_active": 7},
        {"mail": 12},
        {"a" * 300: "b" * 5000},
    ],
)
def test_idn_02_odd_attribute_values_never_crash(attributes: dict[str, Any]) -> None:
    result = classify(subject("Dana Lee", **attributes), UNSANCTIONED)
    assert result.rule


@pytest.mark.parametrize(
    "name",
    [
        "a" * 255,
        "‮svc-backup",
        "svc\x00backup",
        "  ",
        "👩‍💻 dev",
        "Ｓｖｃ-ｂａｃｋｕｐ",
        "=cmd|' /C calc'!A0",
    ],
)
def test_idn_02_hostile_names_never_crash(name: str) -> None:
    result = classify(subject(name))
    assert result.rule
    assert len(result.reason) <= 255


def test_idn_02_the_same_input_always_gives_the_same_answer() -> None:
    record = subject("svc-backup", Department="IT", owner=None)
    assert classify(record, UNSANCTIONED) == classify(record, UNSANCTIONED)


# Found by the hand-labelled comparison (MT-S1-11) ---------------------------------------------
@pytest.mark.parametrize(
    ("login", "display"),
    [("sqlagent", "SQL Server Agent"), ("nessus-scan", "Nessus Scanner"), ("x1", "Print Service")],
)
def test_idn_02_service_words_in_a_display_name_make_a_machine(login: str, display: str) -> None:
    result = classify(subject(display, external_id=login, Department="IT"))
    assert result.identity_class is M, display


def test_idn_02_an_acronym_in_a_display_name_is_not_a_person() -> None:
    result = classify(subject("Jenkins CI", external_id="jenkins", Department="Eng"))
    assert result.identity_class is None  # not a person; no machine evidence either
    assert classify(subject("SQL Admin", external_id="sqladm")).identity_class is None


@pytest.mark.parametrize("name", ["John Smith III", "Mary-Jane O'Neil", "Ana de Silva"])
def test_idn_02_roman_numerals_and_particles_do_not_make_a_name_look_like_an_acronym(
    name: str,
) -> None:
    assert classify(subject(name, external_id="u1")).identity_class is H


def test_idn_02_a_login_ending_in_a_dollar_sign_is_an_ad_machine_account() -> None:
    for login in ("backup$", "WS-0417$", "gmsa-sql$"):
        result = classify(subject("Backup Exec", external_id=login))
        assert (result.identity_class, result.rule) == (M, "machine.ad_machine_account"), login
        assert result.confidence == "high"
    assert classify(subject("Pat Quinn", external_id="$")).identity_class is not M  # just a sign


def test_idn_02_a_department_alone_does_not_earn_high_confidence() -> None:
    only_department = classify(subject("John Doe", external_id="jdoe", Department="Sales"))
    assert (only_department.rule, only_department.confidence) == ("human.person_name", "medium")
    with_title = classify(subject("John Doe", external_id="jdoe", Department="Sales", Title="AE"))
    assert (with_title.rule, with_title.confidence) == ("human.employee_record", "high")
    for key in ("employeeID", "Manager", "givenName", "surname"):
        found = classify(subject("John Doe", external_id="jdoe", **{key: "x"}))
        assert found.rule == "human.employee_record", key


def test_idn_02_a_dotted_login_is_a_person_not_a_prefix_convention() -> None:
    assert classify(subject("Sa Lee", external_id="sa.lee")).identity_class is H
    assert classify(subject("Ci Wang", external_id="ci.wang")).identity_class is H
    assert classify(subject("x", external_id="sa-lee")).identity_class is M  # dash: a convention


@pytest.mark.parametrize(
    "name",
    [
        "Smith, John",
        "O'Brien, Patrick",
        "Núñez, Ana María",
        "John Lee (Contractor)",
        "Ana Díaz (IT)",
    ],
)
def test_idn_02_last_comma_first_and_a_trailing_note_still_look_like_people(name: str) -> None:
    assert classify(subject(name, external_id="u9")).identity_class is H, name


@pytest.mark.parametrize(
    "name", ["Smith,, John", ", John", "John,", "A, B, C", "(IT) John Smith", "Adm - John Smith"]
)
def test_idn_02_malformed_names_are_not_guessed_at(name: str) -> None:
    assert classify(subject(name, external_id="u9")).identity_class is None, name


def test_idn_02_a_dotted_initial_is_not_an_acronym() -> None:
    for name in ("John Q. Doe", "J. R. Smith", "Mary J. Blige"):
        assert classify(subject(name, external_id="u7")).identity_class is H, name
