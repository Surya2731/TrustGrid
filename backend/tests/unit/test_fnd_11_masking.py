"""FND-11-T03: personal data (email addresses, IP addresses) is masked in logs."""

import io
import json
from typing import Any

import pytest

from trustgrid.core.logging import configure_logging, get_logger
from trustgrid.core.privacy import mask_text, mask_value


@pytest.mark.parametrize(
    ("raw", "masked"),
    [
        ("alice@corp.example", "a***@corp.example"),
        ("a@b.io", "a***@b.io"),
        ("first.last+tag@sub.corp.example", "f***@sub.corp.example"),
        (
            "mail alice@corp.example and bob@corp.example now",
            "mail a***@corp.example and b***@corp.example now",
        ),
        ("<alice@corp.example>", "<a***@corp.example>"),
    ],
)
def test_fnd_11_emails_lose_their_local_part(raw: str, masked: str) -> None:
    assert mask_text(raw) == masked


@pytest.mark.parametrize(
    ("raw", "masked"),
    [
        ("203.0.113.45", "203.0.*.*"),
        ("from 10.1.2.3 to 192.168.0.1.", "from 10.1.*.* to 192.168.*.*."),
        ("ip=8.8.8.8;", "ip=8.8.*.*;"),
        ("255.255.255.255", "255.255.*.*"),
        ("2001:db8:85a3:0:0:8a2e:370:7334", "2001:*"),
        ("addr 2001:db8::1 ok", "addr 2001:* ok"),
        ("::1", "::*"),
        ("fe80::1ff:fe23:4567:890a", "fe80:*"),
    ],
)
def test_fnd_11_ip_addresses_keep_only_a_network_prefix(raw: str, masked: str) -> None:
    assert mask_text(raw) == masked


@pytest.mark.parametrize(
    "text",
    [
        "no personal data here",
        "version 3.12.1",
        "build 1.2.3.4.5",  # five groups: not an address
        "999.1.1.1",  # not a valid address
        "time 12:30:45",
        "ratio 1:2:3",
        "",
        "user@localhost",  # no dotted domain: not treated as an email
    ],
)
def test_fnd_11_text_that_is_not_personal_data_is_unchanged(text: str) -> None:
    assert mask_text(text) == text


def test_fnd_11_masking_is_idempotent() -> None:
    once = mask_text("alice@corp.example from 203.0.113.45 and 2001:db8::1")
    assert mask_text(once) == once


def test_fnd_11_masking_reaches_into_nested_values() -> None:
    value = {
        "user": "alice@corp.example",
        "ips": ["10.1.2.3", ("8.8.8.8",)],
        "n": 5,
        "ok": True,
        "none": None,
    }
    assert mask_value(value) == {
        "user": "a***@corp.example",
        "ips": ["10.1.*.*", ("8.8.*.*",)],
        "n": 5,
        "ok": True,
        "none": None,
    }


def test_fnd_11_sets_are_masked_as_lists() -> None:
    assert mask_value({"alice@corp.example"}) == ["a***@corp.example"]


def test_fnd_11_objects_that_print_personal_data_are_masked_too() -> None:
    class Holder:
        def __str__(self) -> str:
            return "holder alice@corp.example"

    assert mask_value(Holder()) == "holder a***@corp.example"


def test_fnd_11_harmless_objects_keep_their_type() -> None:
    marker = object()
    assert mask_value(marker) is marker


def _log_at_debug(**fields: Any) -> dict[str, Any]:
    stream = io.StringIO()
    configure_logging("DEBUG", stream)
    try:
        get_logger("test").debug("processing alice@corp.example", **fields)
    finally:
        configure_logging("INFO")
    return json.loads(stream.getvalue())  # type: ignore[no-any-return]


def test_fnd_11_t03_debug_logs_hold_masked_values_only() -> None:
    entry = _log_at_debug(
        email="alice@corp.example",
        src_ip="203.0.113.45",
        row={"owner": "bob@corp.example", "ip6": "2001:db8::1"},
        peers=["10.9.8.7"],
    )
    text = json.dumps(entry)
    for secret in ("alice", "bob", "203.0.113.45", "10.9.8.7", "db8"):
        assert secret not in text
    assert entry["event"] == "processing a***@corp.example"
    assert entry["email"] == "a***@corp.example"
    assert entry["src_ip"] == "203.0.*.*"
    assert entry["row"] == {"owner": "b***@corp.example", "ip6": "2001:*"}
    assert entry["level"] == "debug"
    assert "timestamp" in entry


def test_fnd_11_t03_exception_text_is_masked() -> None:
    stream = io.StringIO()
    configure_logging("DEBUG", stream)
    try:
        try:
            raise ValueError("cannot reach 203.0.113.45 for alice@corp.example")
        except ValueError:
            get_logger("test").exception("failed")
    finally:
        configure_logging("INFO")
    text = stream.getvalue()
    assert "203.0.113.45" not in text
    assert "alice@corp.example" not in text
    assert "a***@corp.example" in text


def test_fnd_11_logs_without_personal_data_are_not_changed() -> None:
    stream = io.StringIO()
    configure_logging("INFO", stream)
    get_logger("test").info("import_completed", rows=3, status="completed")
    entry = json.loads(stream.getvalue())
    assert (entry["event"], entry["rows"], entry["status"]) == ("import_completed", 3, "completed")
