"""MFA strength, gaps and coverage (IDN-07).

Methods are ranked, strongest first: fido2, passkey, certificate (phishing resistant), then
hardware_otp, totp and other (standard), then push, voice, email and sms (weak). "other" is MFA
whose kind the source does not report. An identity's state is that of its strongest active method:
  phishing_resistant  nothing to do.
  standard            fine for an ordinary identity; a gap for a privileged one.
  weak                SMS, voice, email or push only. Flagged.
  none                the source says there is no MFA (or every method is turned off). Flagged.
  unknown             no MFA data at all. Never a finding: no data is not "no MFA".
One finding per identity, the most specific:
  mfa.none                           high if privileged, otherwise medium.
  mfa.weak                           high if privileged, otherwise low.
  mfa.admin_not_phishing_resistant   medium: a privileged identity whose best method is not
                                     phishing resistant (or whose kind is not reported).
A disabled identity is low. Whether an identity is privileged is decided by the caller
(identity/privilege.py). Only kinds of method are handled here, never a secret.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol

from trustgrid.schemas.mfa import METHOD_ORDER

MfaState = Literal["phishing_resistant", "standard", "weak", "none", "unknown"]
MfaSeverity = Literal["high", "medium", "low"]
_TIERS: dict[str, str] = {
    "fido2": "phishing_resistant",
    "passkey": "phishing_resistant",
    "certificate": "phishing_resistant",
    "hardware_otp": "standard",
    "totp": "standard",
    "other": "standard",
    "push": "weak",
    "voice": "weak",
    "email": "weak",
    "sms": "weak",
}
_STRENGTH_TIERS = ("phishing_resistant", "standard", "weak", "none")


class MethodLike(Protocol):
    @property
    def method(self) -> str: ...
    @property
    def active(self) -> bool: ...


def method_strength(method: str) -> int:
    """Higher is stronger: fido2 is the highest, sms the lowest."""
    return len(METHOD_ORDER) - METHOD_ORDER.index(method)


@dataclass(frozen=True, slots=True)
class MfaFinding:
    rule: str
    severity: MfaSeverity
    method: str | None
    reason: str
    recommendation: str


@dataclass(frozen=True, slots=True)
class MfaAnalysis:
    state: MfaState
    best_method: str | None
    methods: list[str]  # active real methods, strongest first
    finding: MfaFinding | None
    privileged_basis: str | None


def analyze_mfa(
    methods: Sequence[MethodLike], *, privileged_basis: str | None, enabled: bool = True
) -> MfaAnalysis:
    """Judge one identity. An empty list means no data."""
    if not methods:
        return MfaAnalysis("unknown", None, [], None, privileged_basis)
    active = sorted(
        {m.method for m in methods if m.active and m.method in _TIERS}, key=METHOD_ORDER.index
    )
    if not active:
        state: MfaState = "none"
        best = None
    else:
        best = active[0]
        state = _TIERS[best]  # type: ignore[assignment]

    suffix = " for a privileged identity" if privileged_basis else ""
    finding: MfaFinding | None = None
    severity: MfaSeverity
    if state == "none":
        severity = "high" if privileged_basis else "medium"
        finding = MfaFinding(
            "mfa.none",
            severity,
            None,
            f"No multi-factor authentication is enrolled{suffix}",
            "Enrol a second factor, preferably a security key or passkey",
        )
    elif state == "weak":
        severity = "high" if privileged_basis else "low"
        finding = MfaFinding(
            "mfa.weak",
            severity,
            best,
            f"The strongest MFA method is {best}, which can be intercepted or approved by "
            f"mistake{suffix}",
            "Move to an authenticator app, and to a security key or passkey where privileged",
        )
    elif state == "standard" and privileged_basis:
        detail = (
            "its kind is not reported, so phishing resistance cannot be confirmed"
            if best == "other"
            else f"the strongest MFA method is {best}, which is not phishing resistant"
        )
        finding = MfaFinding(
            "mfa.admin_not_phishing_resistant",
            "medium",
            best,
            f"Privileged identity without phishing-resistant MFA: {detail}",
            "Require a security key or passkey for administrators",
        )
    if finding is not None and not enabled:
        finding = MfaFinding(
            finding.rule,
            "low",
            finding.method,
            finding.reason + "; the identity is disabled",
            finding.recommendation,
        )
    return MfaAnalysis(state, best, active, finding, privileged_basis)


@dataclass(frozen=True)
class MfaCoverage:
    applicable: int  # identities MFA applies to
    known: int  # of those, how many the source reports on
    unknown: int
    with_mfa: int
    without_mfa: int
    coverage_percent: float | None  # with_mfa of known; empty when nothing is known
    reported_percent: float | None  # known of applicable
    by_method: dict[str, int]  # identities by their strongest method, and "none"
    by_strength: dict[str, int]


def _percent(part: int, whole: int) -> float | None:
    return round(100 * part / whole, 1) if whole else None


def summarize_coverage(best_methods: Iterable[str], unknown: int) -> MfaCoverage:
    """`best_methods` has one entry per identity the source reports on: its strongest active
    method, or "none". `unknown` is how many applicable identities have no MFA data."""
    by_method: dict[str, int] = {}
    by_strength = dict.fromkeys(_STRENGTH_TIERS, 0)
    known = 0
    for method in best_methods:
        if method != "none" and method not in _TIERS:
            raise ValueError("unknown MFA method")
        by_method[method] = by_method.get(method, 0) + 1
        by_strength["none" if method == "none" else _TIERS[method]] += 1
        known += 1
    without = by_method.get("none", 0)
    ordered = {m: by_method[m] for m in (*METHOD_ORDER, "none") if m in by_method}
    return MfaCoverage(
        applicable=known + unknown,
        known=known,
        unknown=unknown,
        with_mfa=known - without,
        without_mfa=without,
        coverage_percent=_percent(known - without, known),
        reported_percent=_percent(known, known + unknown),
        by_method=ordered,
        by_strength=by_strength,
    )
