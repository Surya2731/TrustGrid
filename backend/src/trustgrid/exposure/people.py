"""Signs that a candidate or contractor may not be who they say (IDN-13). Pure code.

This is personal data about people who applied for a job, so the rules are strict:
  * What somebody typed for device, phone, payment account and resume is turned into a keyed
    fingerprint at once and then forgotten. Two equal fingerprints say that two people share
    something; nobody can read what it is, and without the secret of this installation nobody can
    try out values either. Each organization has its own key, so they cannot be compared.
  * A name, a nationality or a country on its own never adds to the score. Only a difference
    between what somebody claimed and what was seen does, the same for every country, and not when
    a VPN explains it.
  * The score decides nothing. It sorts a list, says why, and a person looks.

There are innocent reasons for every sign: a family shares a computer, somebody applies twice,
somebody travels. The texts say what was seen and never what it means.
"""

import hashlib
import hmac
import json
import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from trustgrid.exposure.phones import one_way
from trustgrid.exposure.words import letters, same_key, says_nothing

Field = Literal["device", "phone", "payment", "resume"]
Severity = Literal["low", "medium", "high"]
Level = Literal["low", "medium", "high"]
SignalCode = Literal[
    "shared_device", "shared_payment", "shared_phone", "shared_resume", "geo_mismatch",
    "timezone_mismatch",
]  # fmt: skip
KINDS = ("candidate", "contractor", "employee")
LEVELS: tuple[Level, ...] = ("high", "medium", "low")
_SHOWN = 20  # references listed with one sign
_RESUME_WORDS = 20  # fewer is a file name or "see attached", not a text to compare
# What the maker of a computer or a form left in. Thousands of machines have the same, so it would
# make strangers look like one person.
_PLACEHOLDERS = {
    "tobefilledbyoem", "oem", "defaultstring", "default", "test", "empty", "invalid", "example",
    "serial", "serialnumber", "systemserialnumber", "chassisserialnumber", "assettag",
    "baseboardserialnumber", "boardserialnumber", "systemproductname", "systemmanufacturer",
    "systemuuid", "systemversion", "noassettag", "noassetinformation",
    "03000200040005000006000700080009",  # one maker's id on a great many boards
}  # fmt: skip
_ZONES = Path(__file__).resolve().parent / "bundled" / "country_zones.json"
_SAYS_NOTHING = re.compile(r"(?i)^(etc/.*|utc|uct|gmt([+-]?0)?|zulu|universal|greenwich)$")


# Fingerprints -----------------------------------------------------------------------------------
class FingerprintKey:
    """Holds the key so that it does not show in a message or a log by accident."""

    __slots__ = ("_key",)

    def __init__(self, key: bytes) -> None:
        self._key = key

    def of(self, text: str) -> str:
        return hmac.new(
            self._key, text.encode("utf-8", "surrogatepass"), hashlib.sha256
        ).hexdigest()

    def __repr__(self) -> str:
        return "FingerprintKey(...)"


def fingerprint_key(secret: str, organization_id: str) -> FingerprintKey:
    """The key of one organization, made from the secret of the installation."""
    label = f"trustgrid people fingerprints v1|{organization_id}"
    return FingerprintKey(hmac.new(secret.encode(), label.encode(), hashlib.sha256).digest())


def _plain(field: Field, value: str, country: str | None) -> str | None:
    """One way of writing a value, or None when it is a filler that many people would share."""
    text = unicodedata.normalize("NFKC", value).casefold()
    if field == "resume":
        words = re.findall(r"\w+", text)
        return " ".join(words) if len(words) >= _RESUME_WORDS and len(set(words)) > 5 else None
    if field == "phone":
        return one_way(text, country)
    text = letters(value)
    if text in _PLACEHOLDERS or says_nothing(value):
        return None
    if len(set(text)) == 1 or len(text) < 4 or text in "0123456789" * 3:
        return None  # 0000, 123456789
    return text


def fingerprint(
    key: FingerprintKey, field: Field, value: str, country: str | None = None
) -> str | None:
    """None: there was nothing in it to compare. `country`: where the person says to be, for a
    phone number without a country code."""
    text = _plain(field, value, country)
    return None if text is None else key.of(f"{field}|{text}")


# Countries and clocks ---------------------------------------------------------------------------
@lru_cache(maxsize=1)
def country_zones() -> dict[str, list[str]]:
    """Country code -> its time zones (from the public IANA table)."""
    found: dict[str, list[str]] = json.loads(_ZONES.read_text(encoding="utf-8"))
    return found


@lru_cache(maxsize=2048)
def _clock(zone: str, year: int) -> tuple[timedelta | None, timedelta | None] | None:
    """How far a zone is from UTC in January and in July."""
    try:
        info = ZoneInfo(zone)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return None
    january, july = datetime(year, 1, 15, 12, tzinfo=UTC), datetime(year, 7, 15, 12, tzinfo=UTC)
    return january.astimezone(info).utcoffset(), july.astimezone(info).utcoffset()


def known_zone(zone: str) -> bool:
    return _clock(zone, 2026) is not None


@lru_cache(maxsize=4096)
def _clock_fits(zone: str, country: str, year: int) -> bool:
    """Does somebody in this country set their clock like that? Names differ (Europe/Paris on a
    computer in Berlin), so the clocks are compared. When it cannot be told: yes."""
    if _SAYS_NOTHING.match(zone):
        return True  # a server, or a browser that hides it
    seen = _clock(zone, year)
    zones = country_zones().get(country)
    if seen is None or not zones or country == "AQ":
        return True
    clocks = [clock for z in zones if (clock := _clock(z, year)) is not None]
    if "/" not in zone and seen[0] == seen[1]:
        # EST and MST are fixed, and people type them where the clock changes in summer.
        return any(seen[0] in clock for clock in clocks)
    return seen in clocks


# The judgement ----------------------------------------------------------------------------------
@dataclass(frozen=True)
class Person:
    """What the judgement may look at. There is no name here, on purpose."""

    id: str
    organization_id: str
    reference: str
    claimed_country: str | None
    seen_country: str | None
    timezone: str | None
    uses_vpn: bool | None
    device_fingerprint: str | None
    phone_fingerprint: str | None
    payment_fingerprint: str | None
    resume_fingerprint: str | None


@dataclass(frozen=True)
class Signal:
    code: SignalCode
    severity: Severity
    text: str
    shared_with: tuple[str, ...] = ()


@dataclass(frozen=True)
class Judgement:
    level: Level
    score: int
    signals: tuple[Signal, ...]


_SHARED: tuple[tuple[Field, SignalCode, Severity, int, str], ...] = (
    ("device", "shared_device", "high", 45, "The same device was used by"),
    ("payment", "shared_payment", "high", 45, "The same payment account was given by"),
    ("phone", "shared_phone", "medium", 25, "The same phone number was given by"),
    ("resume", "shared_resume", "medium", 25, "The same resume text was sent in by"),
)
_NOTHING = Judgement("low", 0, ())
_ORDER: tuple[Severity, ...] = ("high", "medium", "low")


def _mismatches(p: Person, year: int) -> Iterable[tuple[Signal, int]]:
    if p.claimed_country is None:
        return
    if p.seen_country is not None and p.seen_country != p.claimed_country and not p.uses_vpn:
        text = f"Says to be in {p.claimed_country}, but the address used was in {p.seen_country}"
        if p.uses_vpn is None:
            yield Signal("geo_mismatch", "low", f"{text}. Whether a VPN was used is not known"), 10
        else:
            yield Signal("geo_mismatch", "medium", f"{text}, and no VPN was used"), 25
    if p.timezone is not None and not _clock_fits(p.timezone, p.claimed_country, year):
        text = f"The time zone {p.timezone} does not fit {p.claimed_country}, where they say to be"
        yield Signal("timezone_mismatch", "low", text), 10


def judge(people: Sequence[Person], now: datetime) -> dict[str, Judgement]:
    """Person id -> level, score and reasons. People are only compared within an organization."""
    groups: dict[tuple[str, Field, str], list[Person]] = defaultdict(list)
    for p in people:
        for field, *_ in _SHARED:
            value = getattr(p, f"{field}_fingerprint")
            if value:
                groups[(p.organization_id, field, value)].append(p)
    names: dict[tuple[str, Field, str], dict[str, str]] = {}
    for key, same in groups.items():  # one reference in two ways of writing is one person
        who = {same_key(q.reference): q.reference for q in same}
        if len(who) > 1:
            names[key] = dict(sorted(who.items()))
    found: dict[str, Judgement] = {}
    for p in people:
        signals: list[tuple[Signal, int]] = []
        for field, code, severity, points, text in _SHARED:
            shared = names.get((p.organization_id, field, getattr(p, f"{field}_fingerprint") or ""))
            if shared is None:
                continue
            count, me = len(shared) - 1, same_key(p.reference)
            others = [r for k, r in islice(shared.items(), _SHOWN + 1) if k != me][:_SHOWN]
            number = "1 other person" if count == 1 else f"{count:,} other people"
            signals.append((Signal(code, severity, f"{text} {number}", tuple(others)), points))
        signals.extend(_mismatches(p, now.year))
        if not signals:
            found[p.id] = _NOTHING
            continue
        signals.sort(key=lambda s: (_ORDER.index(s[0].severity), -s[1]))
        severities = {s.severity for s, _ in signals}
        level: Level = next((x for x in _ORDER if x in severities), "low")
        score = min(100, sum(points for _, points in signals))
        found[p.id] = Judgement(level, score, tuple(s for s, _ in signals))
    return found
