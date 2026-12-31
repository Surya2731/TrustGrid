"""Shared and generic accounts (IDN-08).

Two signals, both judged when asked and never stored:

  shared.generic_name  the name or login is a generic one ("admin", "root", "shared-ops"), so
                       several people probably use it;
  shared.many_hosts    a person-type account signed in interactively from many different devices
                       within a short window (default: 5 devices in 24 hours, looking back 30 days).

Unknown is never read as bad: with no sign-in events there is simply no host evidence (and the
report says so). Machines and AI agents are expected to fan out and are never judged. A break-glass
account is expected to have a generic name.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal

# Actions that mean a person signed in (a log source's own word for it varies).
INTERACTIVE_ACTIONS = frozenset(
    {"login", "interactive_login", "logon", "sign_in", "console_login", "remote_login", "ssh_login"}
)
EXEMPT_CLASSES = frozenset({"machine", "ai_agent"})

# A name made only of these words says nothing about who uses the account.
GENERIC_WHOLE = frozenset(
    {
        "admin", "administrator", "root", "guest", "user", "test", "tester", "temp", "demo",
        "default", "support", "helpdesk", "operator", "sysadmin", "anonymous",
    }
)  # fmt: skip
# A short name containing one of these is meant for a group.
SHARED_MARKERS = frozenset(
    {"shared", "common", "generic", "team", "group", "pool", "everyone", "public", "communal"}
)
MAX_WORDS_FOR_MARKER = 3

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SPLIT = re.compile(r"[^a-z0-9]+")
_TRAILING_DIGITS = re.compile(r"\d+$")

SharedSeverity = Literal["high", "medium", "low"]


def _words(text: str) -> list[str]:
    """Lower-case words of a name, with camelCase split and trailing digits dropped (admin01)."""
    spaced = _CAMEL.sub(" ", text.strip())
    words = (_TRAILING_DIGITS.sub("", w) for w in _SPLIT.split(spaced.lower()))
    return [w for w in words if w]


def generic_match(name: str, external_id: str, extra: frozenset[str]) -> str | None:
    """The generic word that matched in the name or in the login (the part before an @), or None."""
    for text in (name, external_id.split("@", 1)[0]):
        words = _words(text)
        if not words:
            continue
        whole = " ".join(words)
        if whole in extra or text.strip().lower() in extra:
            return whole
        if all(w in GENERIC_WHOLE for w in words):
            return whole
        if len(words) <= MAX_WORDS_FOR_MARKER:
            for word in words:
                if word in SHARED_MARKERS:
                    return word
    return None


@dataclass(frozen=True)
class HostPeak:
    hosts: int
    window_start: datetime


def peak_hosts(logins: Sequence[tuple[datetime, str]], window: timedelta) -> HostPeak | None:
    """The most distinct devices seen in any window of the given length, and where it starts.
    `logins` are (time, device) pairs in time order. Exactly one window length apart still counts
    as the same window."""
    if not logins:
        return None
    counts: dict[str, int] = {}
    left = 0
    best: HostPeak | None = None
    for when, device in logins:
        counts[device] = counts.get(device, 0) + 1
        while when - logins[left][0] > window:
            gone = logins[left][1]
            counts[gone] -= 1
            if counts[gone] == 0:
                del counts[gone]
            left += 1
        if best is None or len(counts) > best.hosts:
            best = HostPeak(len(counts), logins[left][0])
    return best


@dataclass(frozen=True)
class SharedFinding:
    rule: str
    severity: SharedSeverity
    reason: str
    recommendation: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SharedAnalysis:
    applicable: bool
    findings: list[SharedFinding]
    host_data: bool  # were there any interactive sign-ins with a device to judge
    peak_hosts: int | None


def _severity(privileged_basis: str | None, enabled: bool) -> SharedSeverity:
    if not enabled:
        return "low"
    return "high" if privileged_basis else "medium"


def analyze_shared(
    *,
    name: str,
    external_id: str,
    identity_class: str | None,
    enabled: bool,
    privileged_basis: str | None,
    break_glass: bool,
    logins: Sequence[tuple[datetime, str]],
    extra_generic: frozenset[str],
    threshold: int,
    window_hours: int,
    lookback_days: int,
) -> SharedAnalysis:
    """Judge one identity. `logins` are its successful interactive sign-ins with a device inside
    the look-back period, in time order."""
    if identity_class in EXEMPT_CLASSES:
        return SharedAnalysis(False, [], False, None)
    severity = _severity(privileged_basis, enabled)
    suffix = " for a privileged identity" if privileged_basis else ""
    disabled = "; the identity is disabled" if not enabled else ""
    findings: list[SharedFinding] = []

    matched = None if break_glass else generic_match(name, external_id, extra_generic)
    if matched is not None:
        findings.append(
            SharedFinding(
                "shared.generic_name",
                severity,
                f'The account name contains "{matched}", a generic name that several people '
                f"often share{suffix}{disabled}",
                "Replace it with named accounts, or record who may use it and change its "
                "credentials whenever one of them leaves",
                {"matched": matched},
            )
        )

    peak = peak_hosts(logins, timedelta(hours=window_hours))
    if peak is not None and peak.hosts >= threshold:
        findings.append(
            SharedFinding(
                "shared.many_hosts",
                severity,
                f"Signed in interactively from {peak.hosts} different devices within "
                f"{window_hours} hours{suffix}, which suggests the account is shared{disabled}",
                "Find out who uses it. If several people do, give each their own account",
                {
                    "hosts": peak.hosts,
                    "window_hours": window_hours,
                    "window_start": peak.window_start,
                    "threshold": threshold,
                    "lookback_days": lookback_days,
                },
            )
        )
    return SharedAnalysis(True, findings, bool(logins), peak.hosts if peak else None)
