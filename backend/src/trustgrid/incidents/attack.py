"""Which ATT&CK techniques the rules cover (TEL-06). Pure code, and names that ship with it.

A rule that is on is worth nothing while its logs do not arrive, so that is part of the answer.
"""

from collections import defaultdict
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Literal

from trustgrid.detect.rule import AnyRule, Match, SequenceRule
from trustgrid.incidents.exfil import techniques_in

Status = Literal["covered", "no_data", "off", "gap"]

# Every technique with 10% or more in one of the twelve charts of the threat report (Unit 42, Global
# Incident Response Report 2026, figures 7 to 18), under the tactic where its share is highest.
TOP = {
    "T1078": ("Valid Accounts", "initial_access"),
    "T1566": ("Phishing", "initial_access"),
    "T1190": ("Exploit Public-Facing Application", "initial_access"),
    "T1059": ("Command and Scripting Interpreter", "execution"),
    "T1204": ("User Execution", "execution"),
    "T1569": ("System Services", "execution"),
    "T1136": ("Create Account", "persistence"),
    "T1543": ("Create or Modify System Process", "privilege_escalation"),
    "T1053": ("Scheduled Task/Job", "privilege_escalation"),
    "T1098": ("Account Manipulation", "privilege_escalation"),
    "T1070": ("Indicator Removal", "defense_evasion"),
    "T1562": ("Impair Defenses", "defense_evasion"),
    "T1003": ("OS Credential Dumping", "credential_access"),
    "T1110": ("Brute Force", "credential_access"),
    "T1555": ("Credentials from Password Stores", "credential_access"),
    "T1087": ("Account Discovery", "discovery"),
    "T1083": ("File and Directory Discovery", "discovery"),
    "T1018": ("Remote System Discovery", "discovery"),
    "T1135": ("Network Share Discovery", "discovery"),
    "T1021": ("Remote Services", "lateral_movement"),
    "T1074": ("Data Staged", "collection"),
    "T1560": ("Archive Collected Data", "collection"),
    "T1213": ("Data from Information Repositories", "collection"),
    "T1219": ("Remote Access Tools", "command_and_control"),
    "T1105": ("Ingress Tool Transfer", "command_and_control"),
    "T1071": ("Application Layer Protocol", "command_and_control"),
    "T1567": ("Exfiltration Over Web Service", "exfiltration"),
    "T1048": ("Exfiltration Over Alternative Protocol", "exfiltration"),
    "T1486": ("Data Encrypted for Impact", "impact"),
    "T1490": ("Inhibit System Recovery", "impact"),
    "T1531": ("Account Access Removal", "impact"),
}
# The others that rules which ship name.
_OTHERS = {
    "T1078.004": ("Valid Accounts: Cloud Accounts", "initial_access"),
    "T1189": ("Drive-by Compromise", "initial_access"),
    "T1195": ("Supply Chain Compromise", "initial_access"),
    "T1195.001": (
        "Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
        "initial_access",
    ),
    "T1553.005": ("Subvert Trust Controls: Mark-of-the-Web Bypass", "defense_evasion"),
    "T1656": ("Impersonation", "defense_evasion"),
    "T1110.003": ("Brute Force: Password Spraying", "credential_access"),
    "T1528": ("Steal Application Access Token", "credential_access"),
    "T1552": ("Unsecured Credentials", "credential_access"),
    "T1556": ("Modify Authentication Process", "credential_access"),
    "T1621": ("Multi-Factor Authentication Request Generation", "credential_access"),
    "T1550": ("Use Alternate Authentication Material", "lateral_movement"),
    "T1550.004": ("Use Alternate Authentication Material: Web Session Cookie", "lateral_movement"),
    "T1530": ("Data from Cloud Storage", "collection"),
    "T1572": ("Protocol Tunneling", "command_and_control"),
    "T1657": ("Financial Theft", "impact"),
}
KNOWN = {**TOP, **_OTHERS}
TACTICS = (
    "reconnaissance", "resource_development", "initial_access", "execution", "persistence",
    "privilege_escalation", "defense_evasion", "credential_access", "discovery",
    "lateral_movement", "collection", "command_and_control", "exfiltration", "impact",
)  # fmt: skip


@dataclass(frozen=True)
class RuleState:
    rule: AnyRule
    enabled: bool
    shipped: bool


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    top: bool
    rules: list[RuleState]
    status: Status
    missing_sources: list[str]
    alerts_30d: int


@dataclass(frozen=True)
class Matrix:
    techniques: list[Technique]
    rules_without_technique: list[str]

    def count(self, *, top: bool = False, covered: bool = False) -> int:
        return sum(
            1
            for t in self.techniques
            if (t.top or not top) and (t.status == "covered" or not covered)
        )


def _named_sources(match: Match) -> set[str] | None:
    """The kinds of log a step says it reads; None when one of its alternatives does not say."""
    found: set[str] = set()
    for conditions in match:
        condition = conditions.get("source_type")
        values = None if condition is None else [condition.equals, *(condition.any_of or ())]
        named = {str(v) for v in values or () if v is not None}
        if not named:
            return None
        found |= named
    return found


def needs(rule: AnyRule) -> list[set[str]]:
    """Kinds of log the rule needs: at least one out of every set. A sequence needs one for every
    step; a step that does not say which gets those of the rule that no other step names."""
    every = {s.value for s in rule.sources}
    if not isinstance(rule, SequenceRule):
        return [every]
    steps = [_named_sources(step.match) for step in rule.steps]
    named = set().union(*(s for s in steps if s is not None))
    return [(every - named or every) if s is None else s for s in steps]


def unmet(rule: AnyRule, arriving: Collection[str]) -> set[str]:
    """Kinds of log that keep it from working. A rule that names none reads whatever there is."""
    return {source for need in needs(rule) if need and not need & set(arriving) for source in need}


def matrix(
    rules: Sequence[RuleState],
    arriving: Collection[str],
    alerts: Iterable[tuple[str, int]],
) -> Matrix:
    """`arriving`: kinds of log with an event in the period. `alerts`: (techniques as the rule
    writes them, how many). A rule for a sub-technique counts for the technique above it too."""
    known = dict(KNOWN)
    of: dict[str, list[RuleState]] = defaultdict(list)
    for state in rules:
        for technique in techniques_in(state.rule.technique):
            if technique not in known:  # a rule of their own: we have only its own words for it
                said = state.rule.technique.split(technique, 1)[1].split("/")[0].strip(" -:")
                tactic = state.rule.tactic or known.get(technique.split(".")[0], ("", ""))[1]
                known[technique] = (said or technique, tactic)
    listed = set(TOP) | {t for s in rules for t in techniques_in(s.rule.technique)}

    def places(text: str) -> set[str]:
        named = set(techniques_in(text))
        return named | ({t.split(".")[0] for t in named} & listed)

    for state in rules:
        for technique in places(state.rule.technique):
            of[technique].append(state)
    raised: dict[str, int] = defaultdict(int)
    for text, n in alerts:
        for technique in places(text):
            raised[technique] += n

    def status(mine: Sequence[RuleState]) -> Status:
        on = [s.rule for s in mine if s.enabled]
        if not mine:
            return "gap"
        if not on:
            return "off"
        if arriving and any(not unmet(rule, arriving) for rule in on):
            return "covered"
        return "no_data"

    def order(technique: str) -> tuple[int, str]:
        tactic = known[technique][1]
        return TACTICS.index(tactic) if tactic in TACTICS else len(TACTICS), technique

    return Matrix(
        techniques=[
            Technique(
                id=t,
                name=known[t][0],
                tactic=known[t][1],
                top=t in TOP,
                rules=of[t],
                status=status(of[t]),
                missing_sources=sorted(
                    set().union(*(unmet(s.rule, arriving) for s in of[t] if s.enabled))
                ),
                alerts_30d=raised[t],
            )
            for t in sorted(listed, key=order)
        ],
        rules_without_technique=sorted(
            s.rule.id for s in rules if not s.shipped and not techniques_in(s.rule.technique)
        ),
    )
