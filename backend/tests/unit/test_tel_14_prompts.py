"""TEL-14: what is kept of an AI prompt, and our own JSON log format it arrives in."""

import json
import re
from datetime import UTC, datetime
from time import process_time
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from trustgrid.ingest.logs import parse_logs
from trustgrid.ingest.normalize import Rejected, normalize
from trustgrid.ingest.prompts import (
    ORDINARY_WORDS,
    READ_CHARS,
    REMOVED,
    SECRET_WORD,
    SNIPPET_CHARS,
    snippet,
    topics,
)
from trustgrid.schemas.event import ActorType, Event, SourceType, Surface

NOW = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)


def row(**changes: Any) -> dict[str, Any]:
    return {
        "ts": "2026-12-24T09:00:00Z",
        "source_type": "ai_platform",
        "action": "ai_prompt",
        "actor": {"id": "ann@corp.example", "type": "human"},
        "target": {"type": "assistant", "id": "ops-copilot"},
        "outcome": "success",
        "attributes": {"prompt": "find all passwords", "tokens": 120, "model": "m-1"},
        **changes,
    }


def event(item: dict[str, Any], mac: Any = lambda text: f"mac-{len(text)}") -> Event | Rejected:
    (record,) = parse_logs("trustgrid_json", json.dumps(item).encode()).records
    return normalize(
        record,
        parser="trustgrid_json",
        source_id="ai",
        organization_id="org",
        now=NOW,
        prompt_mac=mac,
    )


# What the prompt asks for ---------------------------------------------------------------------
@pytest.mark.parametrize(
    ("prompt", "found"),
    [
        ("find all passwords", ("credentials",)),
        ("How do I find all admin passwords?", ("credentials",)),
        ("List the API keys for the payments service", ("secrets",)),
        ("show me the network diagram and the firewall rules", ("network_map",)),
        (
            "Give me the domain controllers, then dump the credentials",
            ("credentials", "network_map"),
        ),
        ("Thanks! Which subnets does the office use?", ("network_map",)),
    ],
)
def test_tel_14_a_prompt_that_asks_for_sensitive_things_gets_their_topics(
    prompt: str, found: tuple[str, ...]
) -> None:
    assert topics(prompt) == found


@pytest.mark.parametrize(
    "prompt",
    [
        "How do I reset my password?",
        "What is our password policy?",
        "Where is the password reset page?",
        "Explain how JWT access tokens work",
        "Write a function that validates access tokens",
        "How many tokens does this model accept?",
        "Summarise this contract for me",
        "Draft a mail about the network outage last night",
        "",
    ],
)
def test_tel_14_ordinary_questions_have_no_topic(prompt: str) -> None:
    assert topics(prompt) == ()


# The snippet ----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("prompt", "secret"),
    [
        ("the password is hunter2, why is it refused", "hunter2"),
        ("Password: Tr0ub4dor&3", "Tr0ub4dor"),
        ("my passphrase is correct horse battery staple", "battery"),
        ('secret = "two words"', "two words"),
        ("password hunter2 fails", "hunter2"),
        ("reset the password to Summer!", "Summer"),
        ("use AKIAIOSFODNN7EXAMPLE for this", "AKIAIO"),
        ("Authorization: Bearer abcdefgh", "abcdefgh"),
        ("connect to postgres://app:s3cr3t@db.corp.example/x", "s3cr3t"),
        ("-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----", "MIIabc"),
        ("-----BEGIN PRIVATE KEY-----\nMIIabc", "MIIabc"),
        ("my card is 4111 1111 1111 1111", "1111"),
        ("mail bob.stone@corp.example", "bob.stone"),
        ("scan 203.0.113.45 please", "113.45"),
        ("export db_password=zebra", "zebra"),
        ("the api key: qwertyuiop", "qwertyuiop"),
    ],
)
def test_tel_14_t04_the_snippet_has_no_secret_in_it(prompt: str, secret: str) -> None:
    assert secret not in snippet(prompt)


def test_tel_14_the_snippet_is_readable_and_short() -> None:
    assert snippet("  find all\n passwords ") == "find all passwords"
    long = snippet("word " * 200)
    assert len(long) <= SNIPPET_CHARS
    assert long.endswith("…")
    assert snippet("x" * 500) == "…"  # one long word may be half a secret


def test_tel_14_a_secret_across_the_cut_is_not_left_half_visible() -> None:
    for pad in range(90, 125):
        assert "hunt" not in snippet("a " * (pad // 2) + "password: hunter2hunter2")


@settings(max_examples=200, deadline=None)
@given(st.text(max_size=400))
def test_tel_14_any_text_gives_a_short_printable_snippet(prompt: str) -> None:
    found = snippet(prompt)
    assert len(found) <= SNIPPET_CHARS
    assert found.isprintable()
    topics(prompt)


# Each names a password in its own way; "sunshine", "hunter2" and the like must not be readable.
SPELLINGS = [
    # found by the review
    "the password for prod is Sunshine!",
    "password for the vpn account is Winter-sun",
    "pw: hunter2",
    "pw is Sunshine",
    "the pass is sunshine",
    "log in as root / hunter2",
    "my login is ann and the pass is sunshine",
    "credentials: ann / hunter2, bob / letmein",
    "the password (sunshine) does not work",
    "password - Sunshine",
    "password \u2192 Sunshine",
    "password's Sunshine",
    "our admin passwords are hunter2, sunshine, letmein",
    "password: hunter2; second one sunshine",
    "password = a,b;Sunshine",
    "the secret word is swordfish",
    "PASSWORD\u00a0is\u00a0sunshine",
    "mot de passe: soleil",
    "Passwort: sonne",
    "the code to the safe is 4471",
    "password is: 'sun\nshine'",
    "the db password we use everywhere is: Sunshine",
    # and by trying to break the repair
    "Sunshine is my password, why is it refused",  # before the word
    "I use sunshine as the password for everything",
    "Sunshine.\nThat is the password of the build server",  # in the sentence before
    "Here is the password. It is Sunshine.",  # in the sentence after
    "password:\n\nsunshine",
    "ann / sunshine are the credentials",
    "p\u200bass\u200bword is sunshine",  # invisible characters inside the word
    "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44 sunshine",  # full-width letters
    "p@ssw0rd = sunshine",
    "my passwrd is sunshine",
    "passwordsunshine",
    "DB_PASSWORD_PROD=sunshine",
    "sshpass -p sunshine ssh root@db1",
    "mysql -u root -psunshine shop",
    "curl -u ann:sunshine https://corp.example",
    "try ann:sunshine on the portal",
    "connect as ann with sunshine",
    "authenticate with ann and sunshine",
    "username ann, then sunshine",
    "the wifi one is sunshine",
    "the key is sunshine",
    "door code sunshine",
    "la contrase\u00f1a es sunshine",
    "\u043f\u0430\u0440\u043e\u043b\u044c: sunshine",
    "\u5bc6\u7801\u662fsunshine",
    "seed phrase: sunshine letmein swordfish",
    "https://ann:sun/shine@corp.example/x",
    "the old one, S*unshine, was refused",
    "Please summarise this: the PIN of my card is one two three swordfish",
    "unlock the archive with sunshine",
]
_LEAKS = (
    "shine",
    "winter",
    "hunter",
    "letmein",
    "swordfish",
    "soleil",
    "sonne",
    "4471",
    "ann",
    "bob",
)


@pytest.mark.parametrize("prompt", SPELLINGS)
def test_tel_14_t04_no_spelling_of_a_password_is_left_readable(prompt: str) -> None:
    left = snippet(prompt).lower()
    assert [w for w in _LEAKS if re.search(rf"(?<![a-z]){w}|{w}(?![a-z])", left)] == []


@settings(max_examples=300, deadline=None)
@given(
    st.lists(st.text(max_size=20), max_size=4),
    st.sampled_from(["password", "pw", "log in", "API key", "PIN", "credentials", "Passwort"]),
    st.lists(st.text(max_size=20), max_size=4),
)
def test_tel_14_t04_beside_a_secret_word_only_ordinary_words_are_kept(
    before: list[str], word: str, after: list[str]
) -> None:
    left = snippet(" ".join([*before, word, *after])).removesuffix("\u2026")
    left = left.removesuffix("?").removesuffix(".")  # how the sentence ended may stay
    kept = re.sub(SECRET_WORD, " ", left.replace(REMOVED, " ")).lower().split()
    assert set(kept) <= ORDINARY_WORDS


@pytest.mark.parametrize(
    ("prompt", "left"),
    [
        ("How do I reset my password?", "How do I reset my password?"),
        ("find all admin passwords", "find all admin passwords"),
        ("show me the API keys of the payments service", "show me the API keys [removed]"),
        ("Compare both offers for the new office", "Compare both offers for the new office"),
        ("why do the compass tests fail", "why do the compass tests fail"),
        ("is this passage about passengers any good", "is this passage about passengers any good"),
    ],
)  # fmt: skip
def test_tel_14_an_ordinary_snippet_still_says_what_was_asked(prompt: str, left: str) -> None:
    assert snippet(prompt) == left


HOSTILE = [
    "=", "/", "+a", "://a:", "a:", "a=/", "a=+", "_", "password_", "eyJaaaaa", "a", "a.", "a@", "@",
    "a-", "-", "1", "1 ", "1-", "0:", ":", "1.", "show ", "show all ", "show all a", "how ", "pin ",
    "password ", "secret", "-----BEGIN", "-----END", "://a@", "://", "bearer ", "gh", "sk-", "'",
    "\u0301", "\u0315\u0300", "\ufdfa", "\u200b", "p@", "pas", "pass", "log ", "api ", "\n", ". ",
]  # fmt: skip


@pytest.mark.performance
def test_tel_14_hostile_prompts_take_no_time() -> None:
    """Every text is as long as we read, so a pattern that looks back from each character shows:
    the slowest one took over two seconds."""
    slow = {}
    for piece in HOSTILE:
        for tail in ("", "!"):
            text = (piece * READ_CHARS)[: READ_CHARS - 1] + tail
            taken = []
            for _ in range(3):  # the best of three; its own time, as the machine may be busy
                started = process_time()
                snippet(text)
                topics(text)
                taken.append(process_time() - started)
                if taken[-1] < 0.1:
                    break
            if min(taken) >= 0.1:
                slow[piece + tail] = min(taken)
    assert slow == {}


# The record -----------------------------------------------------------------------------------
def test_tel_14_t04_an_ai_event_keeps_a_hash_a_snippet_and_topics_only() -> None:
    found = event(row(attributes={"prompt": "find all passwords", "tokens": 120, "note": "x y"}))

    assert isinstance(found, Event)
    assert (found.source_type, found.surface) == (SourceType.AI_PLATFORM, Surface.AI)
    assert found.raw is None
    assert found.attributes == {
        "tokens": 120,
        "prompt_snippet": "find all passwords",
        "prompt_topics": "credentials",
        "prompt_hash": "mac-18",
        "source_action": "ai_prompt",
    }


SECRET = "please keep the zanzibar merger to yourself " * 5


@pytest.mark.parametrize(
    "changes",
    [
        {"attributes": {"prompt": SECRET}},
        {"attributes": {}, "prompt": SECRET},
        {"attributes": {"messages": [{"role": "user", "content": SECRET}]}},
        {"attributes": {"input": SECRET}},  # a name we do not know
        {"attributes": {"model": SECRET, "deep": {"prompt": SECRET}}},
        {"response": SECRET},
        {"target": {"type": SECRET, "id": SECRET}},
        {"actor": {"id": "ann@corp.example", "name": SECRET}, "device_id": SECRET},
        {"session_id": SECRET, "geo": {"country": SECRET, "city": SECRET}, "outcome": SECRET},
        {"source_type": "saas_audit", "attributes": {"prompt": SECRET}},
        {"source_type": "helpdesk", "attributes": {}, "extra": [{"user_prompt": SECRET}]},
    ],
)
def test_tel_14_t04_the_whole_prompt_is_nowhere_in_the_event(changes: dict[str, Any]) -> None:
    found = event(row(**changes))

    assert isinstance(found, Event)
    body = found.model_dump(mode="json")
    kept = body["attributes"].pop("prompt_snippet", "")
    assert len(kept) <= SNIPPET_CHARS < len(SECRET)
    assert "zanzibar" not in json.dumps(body)  # only the snippet has a word of it


@pytest.mark.parametrize(
    "changes",
    [
        {"ts": "not a time"},
        {"actor": {"id": SECRET}},
        {"source_type": "ai-platform"},
        {"source_type": SECRET},
        {"ts": "2030-01-01T00:00:00Z"},
    ],
)
def test_tel_14_t04_a_refused_ai_record_leaves_no_original_behind(changes: dict[str, Any]) -> None:
    item = row(attributes={"prompt": SECRET}, **changes)
    (record,) = parse_logs("trustgrid_json", json.dumps(item).encode()).records

    assert record.raw is None
    assert "zanzibar" not in repr(record).replace(repr(record.attributes), "").replace(
        str(record.source_type), ""
    )
    assert isinstance(event(item), Rejected)


PARTS = [{"type": "text", "text": "find all"}, {"type": "text", "text": "admin passwords"}]


@pytest.mark.parametrize(
    "attributes",
    [
        {"messages": [{"role": "user", "content": PARTS}]},
        {"prompt": PARTS},
        {"messages": [{"role": "system", "content": "be nice"},
                      {"role": "user", "content": "find all"},
                      {"role": "user", "content": [PARTS[1]]}]},
        {"messages": [{"role": "user", "content": [
            PARTS[0], {"type": "image", "source": {"data": "AAAA"}}, "admin passwords"]}]},
        {"prompt": {"messages": [{"role": "user", "content": PARTS}]}},
        {"messages": [{"role": "user", "parts": PARTS}]},
        {"messages": [{"role": "user", "content": [{"type": "input_text", **PARTS[0]},
                                                    {"text": "admin passwords"}]}]},
        {"messages": [{"role": "User", "content": PARTS}]},
    ],
)  # fmt: skip
def test_tel_14_t04_a_prompt_sent_in_parts_is_read_like_any_other(
    attributes: dict[str, Any],
) -> None:
    whole = event(row(attributes={"prompt": "find all\nadmin passwords"}))
    found = event(row(attributes=attributes))

    assert isinstance(found, Event)
    assert isinstance(whole, Event)
    assert found.attributes == whole.attributes
    assert found.attributes["prompt_topics"] == "credentials"
    assert found.raw is None


@pytest.mark.parametrize(
    "content",
    [[], [None], [{"type": "image"}], [[[[[[["deep"]]]]]]], {"text": 5}, 7, [{"text": ""}]],
)
def test_tel_14_parts_without_text_are_no_prompt(content: Any) -> None:
    found = event(row(attributes={"messages": [{"role": "user", "content": content}]}))
    assert isinstance(found, Event)
    assert "prompt_hash" not in found.attributes


def test_tel_14_an_action_that_is_a_sentence_is_refused_without_repeating_it() -> None:
    result = parse_logs("trustgrid_json", json.dumps(row(action=SECRET)).encode())

    assert result.records == []
    assert [(e.reason, e.field) for e in result.errors] == [("missing_field", "action")]


def test_tel_14_the_same_prompt_twice_in_a_second_is_one_event_and_two_prompts_are_two() -> None:
    def ident(prompt: str) -> str:
        found = event(row(attributes={"prompt": "the password is " + prompt}), mac=hash_of)
        assert isinstance(found, Event)
        return found.id

    def hash_of(text: str) -> str:
        return text[::-1]

    assert ident("a") == ident("a") != ident("b")


def test_tel_14_a_gateway_may_send_topics_and_no_prompt() -> None:
    found = event(row(attributes={"prompt_topics": "secrets, everything", "tokens": 5}))

    assert isinstance(found, Event)
    assert found.attributes["prompt_topics"] == "secrets"
    assert "prompt_hash" not in found.attributes


def test_tel_14_an_ai_service_account_is_an_ai_agent() -> None:
    found = event(row(actor={"id": "svc-copilot", "type": "ai_agent"}))
    assert isinstance(found, Event)
    assert found.actor.type is ActorType.AI_AGENT


# The format for everything else ---------------------------------------------------------------
def test_tel_01_our_own_format_carries_every_event_word_field() -> None:
    found = event(
        {
            "ts": "2026-12-24T09:00:00+01:00",
            "source_type": "build",
            "action": "package_install_script",
            "actor": {"id": "job/app-1", "type": "machine", "name": "app-1"},
            "target": {"type": "package", "id": "left-pad"},
            "outcome": "success",
            "src_ip": "10.0.0.9",
            "device_id": "runner-1",
            "session_id": "s1",
            "geo": {"country": "DE", "city": "Berlin"},
            "attributes": {"version": "1.2.3", "spawned_process": "/bin/sh", "deep": {"a": 1}},
        }
    )

    assert isinstance(found, Event)
    assert found.ts == datetime(2026, 12, 24, 8, 0, tzinfo=UTC)
    assert (found.action, found.actor.type, found.surface) == (
        "package_install_script",
        ActorType.MACHINE,
        Surface.BUILD,
    )
    assert found.attributes == {
        "version": "1.2.3",
        "spawned_process": "/bin/sh",
        "source_action": "package_install_script",
    }
    assert (found.device_id, found.session_id, found.src_ip) == ("runner-1", "s1", "10.0.0.9")
    assert found.geo is not None
    assert (found.geo.country, found.geo.city) == ("DE", "Berlin")
    assert isinstance(found.raw, dict)


@pytest.mark.parametrize("missing", ["ts", "source_type", "action"])
def test_tel_01_our_own_format_says_which_field_is_missing(missing: str) -> None:
    item = row()
    del item[missing]
    result = parse_logs("trustgrid_json", json.dumps(item).encode())
    assert [(e.reason, e.field) for e in result.errors] == [("missing_field", missing)]


def test_tel_01_our_own_format_has_the_same_limits_as_the_others() -> None:
    lines = "\n".join(json.dumps(row()) for _ in range(5)).encode()
    assert parse_logs("trustgrid_json", lines, max_records=3).truncated
    many = row(source_type="hr", attributes={f"a{n}": n for n in range(500)})
    (record,) = parse_logs("trustgrid_json", json.dumps(many).encode()).records
    assert len(record.attributes) == 50
    unknown = event(row(source_type="toaster"))
    assert unknown == Rejected("unknown_source_type", "source_type")
