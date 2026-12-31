"""IDN-13: signs that somebody is not who they say. Pure code. Only a person ever decides."""

import re
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from trustgrid.exposure.people import (
    KINDS,
    Person,
    fingerprint,
    fingerprint_key,
    judge,
)

NOW = datetime(2026, 12, 25, tzinfo=UTC)
RESUME = (
    "Ten years of backend work on payment systems in three small teams, mostly with Python and "
    "databases, some of it on call, and two years as a team lead"
)
KEY = fingerprint_key("s" * 40, "org-a")


def person(reference: str = "C-1", **more: object) -> Person:
    base = Person(
        id=reference, organization_id="org-a", reference=reference,
        claimed_country="US", seen_country="US", timezone="America/New_York", uses_vpn=False,
        device_fingerprint=None, phone_fingerprint=None, payment_fingerprint=None,
        resume_fingerprint=None,
    )  # fmt: skip
    return replace(base, **more)  # type: ignore[arg-type]


def codes(found: object) -> list[str]:
    return [s.code for s in found.signals]  # type: ignore[attr-defined]


def test_idn_13_t01_a_shared_device_is_a_high_signal() -> None:
    same = fingerprint(KEY, "device", "Device-7F3A")
    assert same is not None
    everyone = [
        person("C-1", device_fingerprint=same),
        person("C-2", device_fingerprint=fingerprint(KEY, "device", " device-7f3a ")),
        person("C-3", device_fingerprint=fingerprint(KEY, "device", "device-9999")),
    ]
    judged = judge(everyone, NOW)
    assert (judged["C-1"].level, judged["C-2"].level, judged["C-3"].level) == (
        "high",
        "high",
        "low",
    )
    (signal,) = judged["C-1"].signals
    assert (signal.code, signal.severity, signal.shared_with) == ("shared_device", "high", ("C-2",))
    assert same not in signal.text


def test_idn_13_t02_a_claimed_country_that_does_not_fit_is_a_medium_signal() -> None:
    found = judge([person(seen_country="BR", timezone="America/Sao_Paulo")], NOW)["C-1"]
    assert [(s.code, s.severity) for s in found.signals] == [
        ("geo_mismatch", "medium"),
        ("timezone_mismatch", "low"),
    ]
    assert found.level == "medium"


def test_idn_13_t03_a_reused_payment_account_is_a_high_signal() -> None:
    a = fingerprint(KEY, "payment", "GB29 NWBK 6016 1331 9268 19")
    b = fingerprint(KEY, "payment", "gb29nwbk60161331926819")
    assert a == b
    judged = judge(
        [person("W-1", payment_fingerprint=a), person("W-2", payment_fingerprint=b)], NOW
    )
    assert judged["W-1"].level == judged["W-2"].level == "high"
    assert codes(judged["W-1"]) == ["shared_payment"]


def test_idn_13_t04_a_clean_candidate_is_low() -> None:
    found = judge([person()], NOW)["C-1"]
    assert (found.level, found.score, found.signals) == ("low", 0, ())
    empty = person(claimed_country=None, seen_country=None, timezone=None, uses_vpn=None)
    assert judge([empty], NOW)["C-1"].score == 0


def test_idn_13_t05_every_flagged_record_lists_its_reasons_and_nobody_is_rejected() -> None:
    same = fingerprint(KEY, "resume", " ".join(f"word{n}" for n in range(40)))
    everyone = [
        person(f"C-{n}", device_fingerprint="d", payment_fingerprint="p", phone_fingerprint="f",
               resume_fingerprint=same, seen_country="BR", timezone="Asia/Tokyo")
        for n in range(3)
    ]  # fmt: skip
    for found in judge(everyone, NOW).values():
        assert found.score == 100
        assert len(found.signals) == 6
        for signal in found.signals:
            assert signal.text
            assert not re.search(r"reject|fraud|fake|criminal|deny|do not hire", signal.text, re.I)
        assert [s.severity for s in found.signals] == sorted(
            (s.severity for s in found.signals), key=["high", "medium", "low"].index
        )


@pytest.mark.parametrize("country", ["KP", "IR", "RU", "CN", "NG", "US"])
def test_idn_13_a_country_alone_never_counts(country: str) -> None:
    assert (
        judge([person(claimed_country=country, seen_country=country, timezone=None)], NOW)[
            "C-1"
        ].score
        == 0
    )
    assert (
        judge([person(claimed_country=country, seen_country=None, timezone=None)], NOW)["C-1"].score
        == 0
    )
    assert (
        judge([person(claimed_country=None, seen_country=country, timezone=None)], NOW)["C-1"].score
        == 0
    )


def test_idn_13_the_same_mismatch_counts_the_same_for_every_country() -> None:
    scores = {
        judge([person(claimed_country=a, seen_country=b, timezone=None)], NOW)["C-1"].score
        for a, b in [("US", "KP"), ("US", "CA"), ("KP", "US"), ("DE", "FR"), ("NG", "GB")]
    }
    assert len(scores) == 1


def test_idn_13_a_vpn_explains_the_address() -> None:
    away = person(seen_country="BR", timezone="America/New_York")
    assert codes(judge([replace(away, uses_vpn=True)], NOW)["C-1"]) == []
    unknown = judge([replace(away, uses_vpn=None)], NOW)["C-1"]
    assert (unknown.level, codes(unknown)) == ("low", ["geo_mismatch"])
    assert "VPN" in unknown.signals[0].text


@pytest.mark.parametrize(
    ("claimed", "zone", "fits"),
    [
        ("US", "America/Los_Angeles", True),
        ("US", "US/Eastern", True),  # an old name
        ("DE", "Europe/Paris", True),  # the same clock all year
        ("IN", "Asia/Calcutta", True),
        ("US", "UTC", True),  # a server or a careful browser: it says nothing
        ("US", "Etc/GMT", True),
        ("US", "Asia/Tokyo", False),
        ("GB", "Asia/Karachi", False),
        ("US", "EST", True),  # an abbreviation: the same clock for part of the year
        ("US", "MST", True),
        ("US", "HST", True),
        ("US", "EST5EDT", True),
        ("DE", "CET", True),
        ("GB", "EST", False),
        ("GB", "CET", False),
        ("AQ", "Asia/Tokyo", True),  # stations there keep many clocks
        ("BV", "Asia/Tokyo", True),  # a place with no clock on record
    ],
)
def test_idn_13_a_time_zone_is_compared_by_its_clock(claimed: str, zone: str, fits: bool) -> None:
    found = judge([person(claimed_country=claimed, seen_country=None, timezone=zone)], NOW)["C-1"]
    assert (found.signals == ()) is fits


def test_idn_13_people_of_two_organizations_never_share() -> None:
    a = person("C-1", device_fingerprint="same")
    b = replace(person("C-2", device_fingerprint="same"), organization_id="org-b")
    assert all(not j.signals for j in judge([a, b], NOW).values())


def test_idn_13_many_people_on_one_device_are_listed_but_not_without_end() -> None:
    judged = judge([person(f"C-{n:03}", device_fingerprint="d") for n in range(100)], NOW)
    (signal,) = judged["C-000"].signals
    assert len(signal.shared_with) == 20
    assert "99 other people" in signal.text


# Fingerprints -----------------------------------------------------------------------------------
def test_idn_13_a_fingerprint_depends_on_the_organization_the_secret_and_the_field() -> None:
    value = "4155550142"
    found = {
        fingerprint(fingerprint_key(secret, org), field, value)
        for secret in ("s" * 40, "t" * 40)
        for org in ("org-a", "org-b")
        for field in ("phone", "payment")
    }
    assert len(found) == 8
    assert all(re.fullmatch(r"[0-9a-f]{64}", str(f)) for f in found)
    assert "s" * 40 not in repr(KEY)


@pytest.mark.parametrize(
    ("field", "left", "right"),
    [
        ("phone", "+1 (202) 555-0142", "0012025550142"),
        ("device", "ＡBC-123-x", "abc-123-X"),
        ("payment", "ACCT-000111222", "acct 000111222"),
        ("resume", ", ".join(RESUME.split()), RESUME.upper().replace(" ", "\n")),
    ],
)
def test_idn_13_one_value_written_in_two_ways_gives_one_fingerprint(
    field: str, left: str, right: str
) -> None:
    assert fingerprint(KEY, field, left) == fingerprint(KEY, field, right) is not None  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("field", "value"),
    [("device", v) for v in ("", "  ", "N/A", "unknown", "none", "-", "00000000-0000-0000")]
    + [("phone", v) for v in ("n/a", "0000000000", "12345", "call me", "+1 111 111 1111")]
    + [("payment", v) for v in ("tbd", "0", "xxxxxxxxxx", "pending")]
    + [("resume", v) for v in ("see attached", "resume.pdf", "a " * 100)],
)  # fmt: skip
def test_idn_13_a_filler_value_is_not_something_people_share(field: str, value: str) -> None:
    assert fingerprint(KEY, field, value) is None  # type: ignore[arg-type]


PLACEHOLDERS = (
    "To be filled by O.E.M.", "To Be Filled By O.E.M", "Default string", "System Serial Number",
    "0000000000", "00:00:00:00:00:00", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "Not Specified",
    "03000200-0400-0500-0006-000700080009", "123456789", "0123456789", "Not Applicable",
    "Chassis Serial Number", "Base Board Serial Number", "INVALID", "System Product Name",
    "None given", "O.E.M.", "Serial Number", "Not Available",
)  # fmt: skip


@pytest.mark.parametrize("value", PLACEHOLDERS)
def test_idn_13_what_a_maker_left_in_is_not_a_device(value: str) -> None:
    assert fingerprint(KEY, "device", value) is None


def test_idn_13_a_real_serial_number_is_a_device() -> None:
    for value in (
        "5CD1234XYZ",
        "PF-2ABCDE",
        "C02XL0GTJGH5",
        "4c4c4544-0042-3510-8051-b4c04f4d3132",
    ):
        assert fingerprint(KEY, "device", value) is not None


def same_number(one: str, country: str | None, other: str, other_country: str | None) -> bool:
    left = fingerprint(KEY, "phone", one, country)
    right = fingerprint(KEY, "phone", other, other_country)
    assert left is not None
    assert right is not None
    return left == right


@pytest.mark.parametrize(
    ("one", "country", "other", "other_country"),
    [
        ("+1 202 555 0142", None, "(202) 555-0142", "US"),
        ("+1 202 555 0142", "GB", "001 202 555 0142", None),  # the code in it counts, not the claim
        ("1-202-555-0142", "US", "202.555.0142", "CA"),
        ("011 44 20 7946 0958", "US", "+44 (0)20 7946 0958", None),
        ("+49 171 2345678", None, "0171/2345678", "DE"),
        ("+49 171 2345678", None, "4917 12345678", "DE"),  # a sheet dropped the plus
        ("+39 06 1234 5678", None, "06 1234 5678", "IT"),  # the zero stays in Italy
        ("+7 912 345 67 89", None, "8 912 345-67-89", "RU"),
        ("+91 98765 43210", None, "098765 43210", "IN"),
        ("202 555 0142", None, "(202) 555-0142", None),  # nobody knows where, but the same digits
    ],
)
def test_idn_13_one_phone_number_however_it_is_written(
    one: str, country: str | None, other: str, other_country: str | None
) -> None:
    assert same_number(one, country, other, other_country)


@pytest.mark.parametrize(
    ("one", "country", "other", "other_country"),
    [
        ("+1 202 555 0111", None, "+1 302 555 0111", None),
        ("202 555 0111", "US", "302 555 0111", "US"),
        ("+44 20 2555 0111", None, "+1 202 555 0111", None),
        ("0171 2345678", "DE", "0171 2345678", "AT"),  # the same digits in two countries
        ("0171 2345678", None, "0171 2345678", "DE"),  # it cannot be told, so it is not said
        ("+49 171 23456789", None, "+49 171 2345678", None),
        ("9198765432", "IN", "+91 98765432", None),
        ("+55 55 99999 1234", None, "+55 99999 1234", None),
    ],
)
def test_idn_13_two_different_phone_numbers(
    one: str, country: str | None, other: str, other_country: str | None
) -> None:
    assert not same_number(one, country, other, other_country)


def test_idn_13_one_person_written_in_two_ways_does_not_share_with_themselves() -> None:
    judged = judge(
        [person("CAND-9", device_fingerprint="d"), person("cand-9", device_fingerprint="d")], NOW
    )
    assert all(not j.signals for j in judged.values())


def test_idn_13_the_kinds() -> None:
    assert KINDS == ("candidate", "contractor", "employee")


@pytest.mark.parametrize(
    ("number", "country"),
    [
        ("555-0142", "US"),
        ("555 0142", None),
        ("7654312", "DE"),
        ("0 7654312", "DE"),
        ("20 7946 09", "GB"),
        ("7946 0958", "GB"),
        ("9876 5432", "AU"),
        ("623 4567", "NL"),
        ("87654321", "CN"),
        ("2765 4321", "TW"),  # eight digits: a whole number in Hong Kong, a local one in Taipei
        ("765 4321", None),
        ("+1 555 0142", None),
        ("+49 7654312", None),
        ("6 1234 5678", None),
        ("62 21 1234 567", "ID"),  # either the country code or an area code
    ],
)
def test_idn_13_a_number_that_is_not_complete_is_shared_with_nobody(
    number: str, country: str | None
) -> None:
    assert fingerprint(KEY, "phone", number, country) is None


@pytest.mark.parametrize(
    ("full", "without_plus", "national", "country"),
    [
        ("+33 6 12 34 56 78", "33612345678", "06 12 34 56 78", "FR"),
        ("+34 612 345 678", "34612345678", "612 345 678", "ES"),
        ("+31 6 12345678", "31612345678", "06-12345678", "NL"),
        ("+45 20 12 34 56", "4520123456", "20 12 34 56", "DK"),
        ("+48 512 345 678", "48512345678", "512 345 678", "PL"),
        ("+65 8123 4567", "6581234567", "8123 4567", "SG"),
        ("+61 412 345 678", "61412345678", "0412 345 678", "AU"),
        ("+44 7700 900123", "447700900123", "07700 900123", "GB"),
        ("+49 30 12345678", "493012345678", "030 12345678", "DE"),
        ("+91 98765 43210", "919876543210", "98765 43210", "IN"),
        ("+254 712 345678", "254712345678", "0712 345678", "KE"),
        ("+39 06 1234 5678", "390612345678", "06 1234 5678", "IT"),
        ("+39 333 123 4567", "393331234567", "333 123 4567", "IT"),
        ("+354 581 2345", "3545812345", "581 2345", "IS"),
        ("+36 30 123 4567", "36301234567", "06 30 123 4567", "HU"),
        ("+7 912 345 67 89", "79123456789", "8 912 345-67-89", "RU"),
    ],
)
def test_idn_13_a_lost_plus_is_seen_by_how_long_a_number_is_there(
    full: str, without_plus: str, national: str, country: str
) -> None:
    assert same_number(full, None, without_plus, country)
    assert same_number(full, None, national, country)
