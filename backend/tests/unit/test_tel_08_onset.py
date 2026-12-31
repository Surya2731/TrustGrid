"""TEL-08: the first moment of an alert that is not normal, from which the time to exfiltration is
counted. Some rules begin with an event of the owner's."""

import pytest
from rule_helpers import MB, T0, at, ev, fire, process, rules, web

from trustgrid.detect.engine import Alert, DetectEvent, evaluate
from trustgrid.detect.loader import load_rule_text

FIRED = {
    "DR-001",
    "DR-003",
    "DR-003B",
    "DR-021",
    "DR-027",
    "DR-027B",
    "DR-027C",
    "DR-027D",
    "DR-028",
}  # fmt: skip - these say so in their file


def test_tel_08_the_rules_that_begin_with_something_ordinary_say_so() -> None:
    assert {i for i, r in rules().items() if getattr(r, "onset", "first") == "fired"} == FIRED


@pytest.mark.parametrize(
    ("rule", "events"),
    [
        ("DR-001", [ev(T0, "login", country="DE"), ev(at(minutes=50), "login", country="NG")]),
        (
            "DR-003",
            [
                ev(T0, "sso", session_id="s", device_id="ws-1"),
                ev(at(minutes=50), "sso", session_id="s", device_id="ws-2"),
            ],
        ),
        (
            "DR-003B",
            [
                ev(T0, "sso", session_id="s", src_ip="1"),
                ev(at(minutes=50), "sso", session_id="s", src_ip="2"),
            ],
        ),
        (
            "DR-021",
            [
                web(at(minutes=49), "get", "https://news.example.net/"),
                process(at(minutes=50), "powershell.exe", "powershell -enc SQBFAFgA"),
            ],
        ),
        ("DR-028", [ev(at(minutes=n), "login", device_id=f"d{n}") for n in (0, 20, 30, 40, 50)]),
    ],
)
def test_tel_08_the_owners_own_event_is_not_the_onset(rule: str, events: list[DetectEvent]) -> None:
    (alert,) = fire(rule, events)

    assert alert.first_seen == events[0].ts
    assert alert.onset_at == alert.fired_at == at(minutes=50)


def test_tel_08_an_attack_that_begins_with_its_first_event_begins_there() -> None:
    archive = ev(T0, "file_create", "ann", source_type="endpoint", target_id="C:\\a.7z")
    upload = web(at(minutes=30), "put", "https://drop.example.net/u", bytes_sent=150 * MB)

    (alert,) = fire("DR-014", [archive, upload])

    assert (alert.onset_at, alert.fired_at) == (T0, at(minutes=30))


def test_tel_08_a_baseline_begins_when_it_goes_too_far() -> None:
    """The hour also holds what the account did as always before that."""

    def used(when: object, tokens: int) -> DetectEvent:
        return ev(
            when, "ai_prompt", "svc", source_type="ai_platform", actor_type="machine",  # type: ignore[arg-type]
            attributes={"tokens": tokens},
        )  # fmt: skip

    usual = [used(at(hours=-h), 2000) for h in range(1, 73)]
    (alert,) = fire("DR-026", [*usual, used(T0, 500), used(at(minutes=40), 90_000)])

    assert alert.first_seen == T0
    assert alert.onset_at == alert.fired_at == at(minutes=40)


def test_tel_08_a_first_seen_rule_begins_with_the_new_value() -> None:
    def login(when: object, ip: str) -> DetectEvent:
        return ev(when, "login", "root", source_type="hypervisor", device_id="esx", src_ip=ip)  # type: ignore[arg-type]

    known = [login(at(days=-n), "10.0.0.5") for n in range(5, 0, -1)]
    events = [*known, login(at(minutes=1), "10.0.0.5"), login(at(minutes=9), "203.0.113.9")]
    (alert,) = fire("DR-019", events)

    assert alert.onset_at == at(minutes=9)


def test_tel_08_an_episode_that_goes_on_keeps_its_onset() -> None:
    logins = [ev(at(minutes=10 * n), "login", country="DE" if n % 2 else "NG") for n in range(5)]

    (alert,) = fire("DR-001", logins)

    assert (alert.onset_at, alert.last_seen) == (at(minutes=10), at(minutes=40))


def test_tel_08_the_key_is_checked_and_an_alert_made_by_hand_has_an_onset() -> None:
    text = (
        "id: T-1\nname: T\nseverity: low\ntype: threshold\nmatch: {action: a}\nthreshold: 2\n"
        "window: 1h\nonset: {}\n"
    )
    loaded = load_rule_text(text.replace("{}", "fired")).loaded
    assert loaded is not None
    (alert,) = evaluate(loaded.rule, [ev(T0, "a"), ev(at(minutes=5), "a")])
    assert alert.onset_at == at(minutes=5)
    assert load_rule_text(text.replace("{}", "sometimes")).errors
    made = Alert("r", "R", "low", "", "x", at(hours=1), T0, at(hours=1), 1, ("e",), "", {})
    assert made.onset_at == T0
