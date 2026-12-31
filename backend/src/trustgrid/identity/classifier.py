"""Classify an identity as human, machine, AI agent or shadow, and say why (IDN-02).

Plain rules, no scoring model: every answer names the rule that decided it, gives a short reason
and a confidence, so a person can see why an account was labelled and disagree with evidence.

Order of precedence (first match wins):
  1. AI agent  - the account is marked as an assistant or bot, or named like one.
  2. Machine   - a "$" login, interactive logon off, only keys and no console password, or a
                 service name.
  3. Shadow    - it lives in a source that is not sanctioned and matches no account in one.
  4. Human     - a person-like name, employee attributes, an email sign-in or a console password.
  5. None      - not enough evidence. The answer is "unclassified", never a guess.
A class that the source system states outright is not decided here at all (see the service).

Care taken to avoid false matches: name markers (svc, job, bot ...) are only looked for in
identifier-like strings (no spaces) plus a short list of words that name a service even in a
display name ("Server", "Scanner"), so a person called "Sa Lee" or "Robert Botha" is not a
machine. A name with an all-capitals word ("SQL Server", "Jenkins CI") is an acronym, not a
person. Reasons quote the marker, not the account name.
"""

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from trustgrid.schemas.identity import IdentityClass

Confidence = Literal["high", "medium", "low"]

# rule id -> confidence. The API uses this to show confidence for stored results.
RULE_CONFIDENCE: dict[str, Confidence] = {
    "source.stated": "high",
    "ai.type_marker": "high",
    "ai.owner_marker": "high",
    "ai.name_marker": "medium",
    "machine.no_interactive_logon": "high",
    "machine.ad_machine_account": "high",
    "machine.aws_programmatic_only": "medium",
    "machine.name_marker": "medium",
    "shadow.unsanctioned": "medium",
    "human.employee_record": "high",
    "human.person_name": "medium",
    "human.sign_in_email": "medium",
    "human.console_login": "medium",
    "none.insufficient_evidence": "low",
}

_STRONG_MACHINE = frozenset(
    {
        "svc", "service", "srv", "daemon", "agent", "bot", "robot", "automation", "scheduler",
        "batch", "job", "pipeline", "runner", "etl", "worker", "cron",
    }
)  # fmt: skip
_WEAK_FIRST = frozenset({"sa", "app", "ci", "api", "integration"})  # first part, then - or _
# Words that name a service even inside a display name with spaces ("SQL Server Agent").
_DISPLAY_MACHINE = frozenset(
    {"service", "server", "scanner", "daemon", "scheduler", "pipeline", "automation", "svc", "srv"}
)
_AI_NAME = frozenset({"assistant", "copilot", "chatbot", "llm", "gpt", "aiagent"})
_AI_TYPE = frozenset({"assistant", "bot", "ai", "copilot", "llm", "chatbot", "gpt"})
_AI_OWNER = frozenset({"assistant", "bot", "copilot", "chatbot", "llm"})

_TYPE_KEYS = ("accounttype", "category", "identitytype", "kind", "ownertype", "type")
_INTERACTIVE_KEYS = ("allowinteractivelogon", "interactivelogon")
_EMAIL_KEYS = ("mail", "email", "emailaddress", "userprincipalname", "upn")
# Only attributes a person has. A department or cost centre is not here: service accounts carry
# those too, so they must not raise confidence.
_EMPLOYEE_KEYS = frozenset(
    {"title", "jobtitle", "employeeid", "employeenumber", "manager", "givenname", "surname", "sn"}
)
_ROMAN_SUFFIX = frozenset({"II", "III", "IV", "VI"})

_WHITESPACE = re.compile(r"\s")
_NOTE = re.compile(r"\s*\([^()]*\)\s*$")  # a trailing "(Contractor)"
_FIRST_PART = re.compile(r"([A-Za-z0-9]+)([^A-Za-z0-9]?)")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SPLIT = re.compile(r"[^0-9a-z]+")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s.]{2,}$")
_NAME_EXTRA = frozenset("'.-’")
_FALSE_WORDS = frozenset({"false", "no", "0", "n", "off"})


@dataclass(frozen=True)
class Subject:
    """What the classifier needs to know about an identity."""

    source: str
    external_id: str
    name: str
    owner: str | None
    raw_attributes: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Context:
    """What is known about the rest of the inventory."""

    sanctioned_sources: frozenset[str] = frozenset()
    known_accounts: frozenset[str] = frozenset()  # account keys found in sanctioned sources


@dataclass(frozen=True)
class Classification:
    identity_class: IdentityClass | None
    rule: str
    reason: str
    confidence: Confidence


# One identifier-like string and its tokens: (tokens, text).
_Named = list[tuple[list[str], str]]


def confidence_of(rule: str | None) -> Confidence | None:
    return RULE_CONFIDENCE.get(rule) if rule else None


# Helpers -------------------------------------------------------------------------------------
def _tokens(text: str) -> list[str]:
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text)
    if not text.islower():  # camelCase can only hide in text that is not all lower case
        text = _CAMEL.sub(" ", text)
    return [part for part in _SPLIT.split(text.lower()) if part]


def _identifier_like(text: str) -> bool:
    return bool(text) and _WHITESPACE.search(text) is None


def _attributes(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Attribute values by normalised key (lower case, no _ or -). The first one wins."""
    found: dict[str, Any] = {}
    for key, value in raw.items():
        if isinstance(key, str):
            found.setdefault(key.lower().replace("_", "").replace("-", ""), value)
    return found


def _is_false(value: Any) -> bool:
    if value is False:
        return True
    if type(value) is int:
        return value == 0
    return isinstance(value, str) and value.strip().lower() in _FALSE_WORDS


def _is_true(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _identifier_token_lists(subject: Subject) -> _Named:
    """(tokens, text) for the strings where markers are trusted: identifier-like names and logins.
    An AWS ARN is reduced to its last path part."""
    lists: _Named = []
    for text in (subject.name, subject.external_id):
        if text.startswith("arn:"):
            text = text.rsplit("/", 1)[-1]
        if _identifier_like(text):
            parts = _tokens(text)
            if parts:
                lists.append((parts, text))
    return lists


def account_keys(subject: Subject) -> set[str]:
    """Whole values that name this account, lower case: login, name and any email address."""
    keys = {subject.external_id.strip().lower(), subject.name.strip().lower()}
    attrs = _attributes(subject.raw_attributes)
    for key in _EMAIL_KEYS:
        value = attrs.get(key)
        if isinstance(value, str) and value.strip():
            keys.add(value.strip().lower())
    keys.discard("")
    return keys


def _person_like(name: str) -> bool:
    """A person's name: 2 to 5 words of letters (with ' . -), "Last, First" allowed, a trailing
    "(note)" ignored. A word written entirely in capitals ("SQL", "CI") is an acronym, not a name,
    except roman-numeral suffixes."""
    name = _NOTE.sub("", name)
    if name.count(",") > 1:
        return False
    if "," in name:
        left, right = name.split(",")
        if not left.split() or not right.split():
            return False
    words = name.replace(",", " ").split()
    if not 2 <= len(words) <= 5:
        return False
    for word in words:
        if len(word) > 40 or not word[0].isalpha():
            return False
        if not all(ch.isalpha() or ch in _NAME_EXTRA for ch in word):
            return False
        letters = word.rstrip(".")  # an initial such as "Q." is a name part, not an acronym
        if len(letters) >= 2 and letters.isupper() and letters not in _ROMAN_SUFFIX:
            return False
    return True


def _adjacent(parts: list[str], first: str, second: str) -> bool:
    if len(parts) < 2 or first not in parts:
        return False
    return any(a == first and b == second for a, b in zip(parts, parts[1:], strict=False))


def _dash_after_first(text: str, first: str) -> bool:
    """True for sa-deploy and app_reporting, false for sa.lee (a person's first.last login)."""
    match = _FIRST_PART.match(text)
    return match is not None and match.group(1).lower() == first and match.group(2) in ("-", "_")


def _truncate(text: str) -> str:
    return text if len(text) <= 255 else text[:254] + "…"


def _result(identity_class: IdentityClass | None, rule: str, reason: str) -> Classification:
    return Classification(identity_class, rule, _truncate(reason), RULE_CONFIDENCE[rule])


# Rules ---------------------------------------------------------------------------------------
def _ai(subject: Subject, attrs: dict[str, Any], named: _Named) -> Classification | None:
    for key in _TYPE_KEYS if attrs else ():
        value = attrs.get(key)
        if isinstance(value, str):
            hit = sorted(set(_tokens(value)) & _AI_TYPE)
            if hit:
                return _result(
                    IdentityClass.AI_AGENT,
                    "ai.type_marker",
                    f"Attribute '{key}' marks it as '{hit[0]}'",
                )
    if subject.owner:
        words = _tokens(subject.owner)
        hit = sorted(set(words) & _AI_OWNER)
        marker = hit[0] if hit else ("ai agent" if _adjacent(words, "ai", "agent") else None)
        if marker:
            return _result(
                IdentityClass.AI_AGENT, "ai.owner_marker", f"Owner is marked as '{marker}'"
            )
    for parts, _text in named:
        hit = [] if _AI_NAME.isdisjoint(parts) else sorted(set(parts) & _AI_NAME)
        marker = hit[0] if hit else ("ai agent" if _adjacent(parts, "ai", "agent") else None)
        if marker:
            return _result(
                IdentityClass.AI_AGENT, "ai.name_marker", f"Name contains the AI marker '{marker}'"
            )
    return None


def _machine(subject: Subject, attrs: dict[str, Any], named: _Named) -> Classification | None:
    login = subject.external_id.strip()
    if len(login) > 1 and login.endswith("$"):
        return _result(
            IdentityClass.MACHINE,
            "machine.ad_machine_account",
            "Login ends with '$', which marks a computer or managed service account",
        )
    for key in _INTERACTIVE_KEYS if attrs else ():
        if key in attrs and _is_false(attrs[key]):
            return _result(
                IdentityClass.MACHINE,
                "machine.no_interactive_logon",
                "Interactive logon is switched off for this account",
            )
    if (
        attrs
        and _is_false(attrs.get("passwordenabled"))
        and any(_is_true(attrs.get(key)) for key in ("accesskey1active", "accesskey2active"))
    ):
        return _result(
            IdentityClass.MACHINE,
            "machine.aws_programmatic_only",
            "Has an active access key and no console password",
        )
    for parts, text in named:
        hit = [] if _STRONG_MACHINE.isdisjoint(parts) else sorted(set(parts) & _STRONG_MACHINE)
        if hit:
            return _result(
                IdentityClass.MACHINE,
                "machine.name_marker",
                f"Name contains the service-account marker '{hit[0]}'",
            )
        if len(parts) >= 2 and parts[0] in _WEAK_FIRST and _dash_after_first(text, parts[0]):
            return _result(
                IdentityClass.MACHINE,
                "machine.name_marker",
                f"Name starts with the service-account marker '{parts[0]}'",
            )
    if _WHITESPACE.search(subject.name):
        words = _tokens(subject.name)
        hit = [] if _DISPLAY_MACHINE.isdisjoint(words) else sorted(set(words) & _DISPLAY_MACHINE)
        if hit:
            return _result(
                IdentityClass.MACHINE,
                "machine.name_marker",
                f"Name contains the service-account marker '{hit[0]}'",
            )
    return None


def _is_unsanctioned(subject: Subject, ctx: Context) -> bool:
    if not ctx.sanctioned_sources or subject.source.lower() in ctx.sanctioned_sources:
        return False
    return not (account_keys(subject) & ctx.known_accounts)


def _human(subject: Subject, attrs: dict[str, Any]) -> Classification | None:
    person = _person_like(subject.name)
    if person:
        has_attributes = any(
            (isinstance(v, str) and v.strip()) or type(v) is int
            for k, v in attrs.items()
            if k in _EMPLOYEE_KEYS
        )
        if has_attributes:
            return _result(
                IdentityClass.HUMAN,
                "human.employee_record",
                "Person-like name and employee attributes (such as title or manager)",
            )
        return _result(IdentityClass.HUMAN, "human.person_name", "Name looks like a person's name")
    if _EMAIL.match(subject.external_id.strip()) or _EMAIL.match(subject.name.strip()):
        return _result(
            IdentityClass.HUMAN, "human.sign_in_email", "Sign-in name is an email address"
        )
    if _is_true(attrs.get("passwordenabled")):
        return _result(IdentityClass.HUMAN, "human.console_login", "Has a console password")
    return None


def classify(subject: Subject, ctx: Context | None = None) -> Classification:
    """Decide the class of one identity that the source did not classify itself."""
    ctx = ctx or Context()
    attrs = _attributes(subject.raw_attributes)
    unsanctioned = _is_unsanctioned(subject, ctx)

    named = _identifier_token_lists(subject)
    specific = _ai(subject, attrs, named) or _machine(subject, attrs, named)
    if specific is not None:
        if unsanctioned:
            note = f" It is also not in a sanctioned source ('{subject.source}')."
            return _result(specific.identity_class, specific.rule, specific.reason + note)
        return specific
    if unsanctioned:
        return _result(
            IdentityClass.SHADOW,
            "shadow.unsanctioned",
            f"In source '{subject.source}', which is not a sanctioned source, "
            "and matches no account in one",
        )
    return _human(subject, attrs) or _result(
        None, "none.insufficient_evidence", "Not enough evidence to classify this account"
    )
