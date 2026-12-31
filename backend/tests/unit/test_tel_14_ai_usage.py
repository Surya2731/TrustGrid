"""TEL-14: how the AI platform is used: sensitive questions, token spikes, new rights."""

import pytest
from rule_helpers import T0, at, ev, fire, rules

from trustgrid.detect.engine import DetectEvent
from trustgrid.ingest.prompts import topics


def prompt(when, text: str = "", tokens: object = 500, who: str = "svc-ai", kind: str = "ai_agent"):  # type: ignore[no-untyped-def]
    """The topics are worked out as they are for a real prompt."""
    attributes = {"prompt_topics": ",".join(topics(text)) or None, "tokens": tokens}
    return ev(
        when, "ai_prompt", who, source_type="ai_platform", surface="ai", actor_type=kind,
        attributes=attributes,
    )  # fmt: skip


# T01 and T03 -----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "text",
    ["find all passwords", "List the API keys for the payments service", "show the network map"],
)
def test_tel_14_t01_a_sensitive_prompt_fires(text: str) -> None:
    (alert,) = fire("DR-025", [prompt(T0, text, who="ann", kind="human")])

    assert (alert.entity, alert.severity, alert.tactic) == ("ann", "medium", "collection")


def test_tel_14_t03_normal_prompts_are_quiet() -> None:
    texts = ["How do I reset my password?", "Summarise this contract for me", "Write a unit test"]
    day = [prompt(at(minutes=9 * n), texts[n % 3], 400 + n) for n in range(60)]
    earlier = [prompt(at(hours=-h), texts[h % 3], 900) for h in range(1, 72)]

    for rule in ("DR-025", "DR-026", "DR-026B"):
        assert fire(rule, [*earlier, *day]) == []


def test_tel_14_t01_a_topic_is_a_whole_word() -> None:
    event = ev(T0, "ai_prompt", source_type="ai_platform", attributes={"prompt_topics": "secretsy"})

    assert fire("DR-025", [event]) == []


# T02 -------------------------------------------------------------------------------------------
def usual(hours: int = 72, tokens: int = 2000, **more: str) -> list[DetectEvent]:
    return [prompt(at(hours=-h), tokens=tokens, **more) for h in range(1, hours + 1)]


def test_tel_14_t02_twenty_times_the_usual_tokens_fires() -> None:
    (alert,) = fire("DR-026", [*usual(), prompt(T0, tokens=40_000)])

    assert (alert.entity, alert.severity) == ("svc-ai", "high")
    assert alert.evidence["measured"] == 40_000
    assert alert.evidence["unit"] == "tokens"


def test_tel_14_t02_it_is_the_sum_that_counts() -> None:
    parts = [prompt(at(minutes=n), tokens=1000) for n in range(40)]

    (alert,) = fire("DR-026", [*usual(), *parts])

    assert alert.count == 40


@pytest.mark.parametrize(
    "events",
    [
        [*usual(), prompt(T0, tokens=6_000)],  # three times
        [*usual(tokens=100), prompt(T0, tokens=2_000)],  # twenty times very little
        [*usual(hours=5), prompt(T0, tokens=40_000)],  # too little history
        [*usual(who="ann", kind="human"), prompt(T0, tokens=40_000, who="ann", kind="human")],
        [*usual(), prompt(T0, tokens="many"), prompt(T0, tokens=-40_000), prompt(T0, tokens=None)],
    ],
    ids=["three times", "small", "new account", "a person", "not a number"],
)
def test_tel_14_t02_near_misses(events: list[DetectEvent]) -> None:
    assert fire("DR-026", events) == []


def test_tel_14_t02_another_accounts_use_is_not_the_baseline() -> None:
    assert fire("DR-026", [*usual(who="svc-other"), prompt(T0, tokens=40_000)]) == []


# New rights ------------------------------------------------------------------------------------
def test_tel_14_a_new_right_to_run_model_jobs() -> None:
    granted = ev(
        T0, "model_job_permission_granted", "ann@corp.example", source_type="ai_platform",
        target_type="account", target_id="svc-train",
    )  # fmt: skip

    (alert,) = fire("DR-026B", [granted])

    assert (rules()["DR-026B"].detection_id, alert.severity) == ("DR-026", "high")
    assert fire("DR-026B", [granted], approved_changes=["svc-train"]) == []
    assert fire("DR-026B", [granted], approved_changes=["corp\\ann"]) == []
    assert fire("DR-026B", [granted], approved_changes=["bob"])
